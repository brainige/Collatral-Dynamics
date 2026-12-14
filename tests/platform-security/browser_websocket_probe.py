"""Real-browser WebSocket acceptance using isolated temporary profiles."""

import argparse
import asyncio
import contextlib
import ctypes
import json
import os
import platform
import re
import signal
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from ctypes import wintypes
from pathlib import Path

import websockets
from browser_identity import (
    installed_browser,
    running_process_architecture,
    validate_running_evidence,
)

from backend.security.audit import SecurityAudit
from backend.security.browser import create_browser_app
from backend.security.launch import LocalTransportServer
from backend.security.sessions import SessionGuard, SessionStore
from backend.security.websocket import ReadGrant, WebSocketSecurityContext

BROWSER_NAMES = ("chrome", "edge", "brave")
VERSION_PAGES = {"chrome": "chrome://version", "edge": "edge://version", "brave": "brave://version"}


def validate_debug_websocket_url(url, debug_port):
    """Accept only the expected numeric-loopback browser CDP endpoint."""
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except TypeError, ValueError:
        raise ValueError("unsafe-debug-endpoint") from None
    if (
        parsed.scheme != "ws"
        or parsed.hostname != "127.0.0.1"
        or port != debug_port
        or not parsed.path.startswith("/devtools/browser/")
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("unsafe-debug-endpoint")
    return url


def browser_command(executable, profile):
    """Build tokenless browser argv; navigation happens only through in-memory CDP."""
    return [
        str(executable),
        "--headless=new",
        "--remote-debugging-address=127.0.0.1",
        "--remote-debugging-port=0",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-extensions",
        "--disable-sync",
        "--metrics-recording-only",
        "--no-service-autorun",
        "--window-size=1920,1080",
        "about:blank",
    ]


WINDOWS_CREATE_NO_WINDOW = 0x08000000


def process_options(platform_name):
    if platform_name == "win32":
        return {"creationflags": WINDOWS_CREATE_NO_WINDOW}
    if platform_name in {"linux", "darwin"}:
        return {"start_new_session": True}
    raise ValueError("unsupported-browser-platform")


POSIX_SIGKILL = getattr(signal, "SIGKILL", 9)


class _JobBasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_uint64)
        for name in (
            "ReadOperationCount",
            "WriteOperationCount",
            "OtherOperationCount",
            "ReadTransferCount",
            "WriteTransferCount",
            "OtherTransferCount",
        )
    ]


class _JobExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JobBasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _WindowsJobApi:
    """Small Windows Job Object wrapper used only by the test process controller."""

    def __init__(self):
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        self.kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        self.kernel32.SetInformationJobObject.restype = wintypes.BOOL
        self.kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            wintypes.INT,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        self.kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        self.kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        self.kernel32.TerminateJobObject.restype = wintypes.BOOL
        self.kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        self.kernel32.CloseHandle.restype = wintypes.BOOL
        self.kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    def create(self):
        job = self.kernel32.CreateJobObjectW(None, None)
        if not job:
            raise RuntimeError("browser-cleanup-failed")
        return job

    def set_kill_on_close(self, job):
        information = _JobExtendedLimitInformation()
        information.BasicLimitInformation.LimitFlags = 0x2000
        if not self.kernel32.SetInformationJobObject(
            job,
            9,
            ctypes.byref(information),
            ctypes.sizeof(information),
        ):
            raise RuntimeError("browser-cleanup-failed")

    def assign(self, job, process_handle):
        if not self.kernel32.AssignProcessToJobObject(job, process_handle):
            raise RuntimeError("browser-cleanup-failed")

    def terminate(self, job):
        if not self.kernel32.TerminateJobObject(job, 1):
            raise RuntimeError("browser-cleanup-failed")

    def close(self, job):
        if not self.kernel32.CloseHandle(job):
            raise RuntimeError("browser-cleanup-failed")


def prepare_process_tree(process, platform_name, *, job_api=None):
    """Assign a Windows process to kill-on-close job ownership before testing."""
    if platform_name != "win32":
        return
    api = _WindowsJobApi() if job_api is None else job_api
    job = api.create()
    try:
        api.set_kill_on_close(job)
        api.assign(job, process._handle)
    except Exception:
        api.close(job)
        raise
    process._collatral_job_handle = job


def _cleanup_runner(command):
    return subprocess.run(  # noqa: S603 - fixed system tool and numeric process ID
        command,
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )


def terminate_process_tree(process, platform_name, *, runner=None, kill_group=None, job_api=None):
    """Terminate and reap the whole isolated browser process group/tree/job."""
    if platform_name == "win32":
        job = getattr(process, "_collatral_job_handle", None)
        if job is not None:
            api = _WindowsJobApi() if job_api is None else job_api
            try:
                api.terminate(job)
            finally:
                api.close(job)
            process._collatral_job_handle = None
            process.wait(timeout=5)
            return
        system_root = os.environ.get("SYSTEMROOT")
        if not system_root:
            raise RuntimeError("browser-cleanup-failed")
        command = [
            str(Path(system_root) / "System32" / "taskkill.exe"),
            "/PID",
            str(process.pid),
            "/T",
            "/F",
        ]
        completed = (_cleanup_runner if runner is None else runner)(command)
        if completed.returncode != 0 and process.poll() is None:
            raise RuntimeError("browser-cleanup-failed")
        process.wait(timeout=5)
        return
    if platform_name not in {"linux", "darwin"}:
        raise ValueError("unsupported-browser-platform")
    killer = os.killpg if kill_group is None else kill_group
    try:
        killer(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        process.wait(timeout=5)
        return
    try:
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=5)
        # A leader can exit while descendants ignore SIGTERM. Always escalate
        # when the process group still exists, including outer-timeout references.
        killer(process.pid, POSIX_SIGKILL)
    except ProcessLookupError:
        process.wait(timeout=5)
        return
    process.wait(timeout=5)


def assert_running_version(name, expected_version, page_text):
    """Check browser-owned version text without reflecting it into errors."""
    if name not in BROWSER_NAMES or not isinstance(page_text, str) or len(page_text) > 65536:
        raise RuntimeError("browser-version-mismatch")
    accepted = {expected_version}
    if name == "brave":
        parts = expected_version.split(".")
        if len(parts) == 4:
            accepted.add(".".join(parts[1:]))
    if not any(
        isinstance(version, str)
        and re.search(rf"(?<![0-9.]){re.escape(version)}(?![0-9.])", page_text)
        for version in accepted
    ):
        raise RuntimeError("browser-version-mismatch")


def load_browser_targets(config_path):
    try:
        raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except OSError, UnicodeError, json.JSONDecodeError:
        raise ValueError("Browser target configuration is invalid") from None
    if not isinstance(raw, dict) or not raw or set(raw) - set(BROWSER_NAMES):
        raise ValueError("Browser target configuration is invalid")

    targets = {}
    for name in BROWSER_NAMES:
        if name not in raw:
            continue
        entry = raw[name]
        if not isinstance(entry, dict) or set(entry) != {"executable", "version"}:
            raise ValueError("Browser target configuration is invalid")
        executable = entry["executable"]
        version = entry["version"]
        parts = version.split(".") if isinstance(version, str) else []
        if (
            not isinstance(executable, str)
            or not Path(executable).is_absolute()
            or len(parts) != 4
            or not all(part.isascii() and part.isdigit() for part in parts)
        ):
            raise ValueError("Browser target configuration is invalid")
        targets[name] = (Path(executable), version)
    return targets


GRANT = ReadGrant(
    route_id="TEST_LIVE_STATE",
    resource_id="test-resource",
    world_id="00000000-0000-4000-8000-000000000001",
    run_id="00000000-0000-4000-8000-000000000002",
    epoch_id="00000000-0000-4000-8000-000000000003",
)


class Cdp:
    def __init__(self, websocket):
        self.websocket = websocket
        self.next_id = 0
        self.exceptions = []

    async def call(self, method, params=None, session_id=None):
        self.next_id += 1
        request_id = self.next_id
        message = {"id": request_id, "method": method, "params": params or {}}
        if session_id is not None:
            message["sessionId"] = session_id
        await self.websocket.send(json.dumps(message))
        while True:
            response = json.loads(await asyncio.wait_for(self.websocket.recv(), timeout=8))
            if response.get("method") == "Runtime.exceptionThrown":
                self.exceptions.append("runtime-exception")
            if response.get("id") == request_id:
                if "error" in response:
                    raise RuntimeError(f"CDP {method} failed")
                return response.get("result", {})

    async def evaluate(self, expression, session_id):
        result = await self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "awaitPromise": True,
                "returnByValue": True,
                "timeout": 6000,
            },
            session_id,
        )
        if "exceptionDetails" in result:
            raise RuntimeError("Browser evaluation raised an exception")
        return result.get("result", {}).get("value")


def socket_expression(port, token=None):
    bootstrap = ""
    if token is not None:
        bootstrap = f"""
const response = await fetch('/api/v1/session/bootstrap', {{
  method: 'POST', credentials: 'include',
  headers: {{'Content-Type': 'application/json'}},
  body: JSON.stringify({{bootstrapToken: {json.dumps(token)}}})
}});
if (!response.ok) return {{bootstrapStatus: response.status}};
"""
    return f"""(async () => {{
{bootstrap}
return await new Promise((resolve) => {{
  const ws = new WebSocket('ws://127.0.0.1:{port}/live');
  let data = null;
  const timer = setTimeout(() => {{ ws.close(); resolve({{timeout: true}}); }}, 5000);
  ws.onmessage = (event) => {{ data = JSON.parse(event.data); ws.close(1000); }};
  ws.onerror = () => {{ clearTimeout(timer); resolve({{error: true}}); }};
  ws.onclose = (event) => {{ clearTimeout(timer); resolve({{data, code: event.code}}); }};
}});
}})()"""


def assert_socket_result(result):
    if not isinstance(result, dict) or result.get("code") != 1000:
        raise AssertionError("Unexpected WebSocket result")
    event = result.get("data")
    expected = {
        "routeId": GRANT.route_id,
        "resourceId": GRANT.resource_id,
        "worldId": GRANT.world_id,
        "runId": GRANT.run_id,
        "epochId": GRANT.epoch_id,
        "payload": {"ok": True},
    }
    if event != expected:
        raise AssertionError("WebSocket identity/payload mismatch")


async def wait_for_debug_port(profile: Path) -> int:
    port_file = profile / "DevToolsActivePort"
    for _ in range(100):
        if port_file.exists():
            if port_file.stat().st_size > 4096:
                raise RuntimeError("Browser debugging port data was invalid")
            lines = port_file.read_text(encoding="ascii").splitlines()
            if lines and lines[0].isdigit() and 1 <= int(lines[0]) <= 65535:
                return int(lines[0])
        await asyncio.sleep(0.1)
    raise RuntimeError("Browser debugging port was not created")


async def read_debug_websocket_url(debug_port: int) -> str:
    version_url = f"http://127.0.0.1:{debug_port}/json/version"

    def read_url():
        with urllib.request.urlopen(version_url, timeout=5) as response:
            payload = response.read(16385)
        if len(payload) > 16384:
            raise RuntimeError("Browser debugging metadata was too large")
        url = json.loads(payload).get("webSocketDebuggerUrl")
        return validate_debug_websocket_url(url, debug_port)

    return await asyncio.to_thread(read_url)


async def wait_for_document_ready(cdp, session_id):
    """Wait for a real document state with a bounded total budget."""

    async def poll():
        for _ in range(100):
            if await cdp.evaluate("document.readyState", session_id) == "complete":
                return
            await asyncio.sleep(0.05)
        raise RuntimeError("document-ready-timeout")

    await asyncio.wait_for(poll(), timeout=12)


async def run_browser(name, port, token, targets, expected_architecture, pid_file=None):
    executable, expected_version = targets[name]
    actual_version, _ = installed_browser(name, executable, expected_architecture, sys.platform)
    if actual_version != expected_version:
        raise RuntimeError("browser-version-mismatch")
    with tempfile.TemporaryDirectory(prefix=f"collatral-{name}-") as profile_name:
        process = subprocess.Popen(  # noqa: S603 - fixed local browser and tokenless argv
            browser_command(executable, Path(profile_name)),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            **process_options(sys.platform),
        )
        if pid_file is not None:
            Path(pid_file).write_text(f"{process.pid}\n", encoding="ascii")
        result = None
        process_architecture = None
        try:
            prepare_process_tree(process, sys.platform)
            process_architecture = running_process_architecture(process.pid, sys.platform)
            debug_port = await wait_for_debug_port(Path(profile_name))
            browser_ws = await read_debug_websocket_url(debug_port)
            async with websockets.connect(
                browser_ws,
                ping_interval=None,
                open_timeout=8,
                close_timeout=5,
                max_size=65536,
            ) as websocket:
                cdp = Cdp(websocket)
                target = await cdp.call("Target.createTarget", {"url": "about:blank"})
                attached = await cdp.call(
                    "Target.attachToTarget",
                    {"targetId": target["targetId"], "flatten": True},
                )
                session_id = attached["sessionId"]
                await cdp.call("Page.enable", session_id=session_id)
                await cdp.call("Runtime.enable", session_id=session_id)
                await cdp.call("Page.navigate", {"url": VERSION_PAGES[name]}, session_id=session_id)
                await wait_for_document_ready(cdp, session_id)
                version_text = await cdp.evaluate("document.body.innerText", session_id)
                assert_running_version(name, expected_version, version_text)

                local_url = f"http://127.0.0.1:{port}/"
                await cdp.call("Page.navigate", {"url": local_url}, session_id=session_id)
                await wait_for_document_ready(cdp, session_id)
                first = await cdp.evaluate(socket_expression(port, token), session_id)
                assert_socket_result(first)
                await cdp.call("Page.navigate", {"url": "about:blank"}, session_id)
                await wait_for_document_ready(cdp, session_id)
                await cdp.call("Page.navigate", {"url": local_url}, session_id=session_id)
                await wait_for_document_ready(cdp, session_id)
                second = await cdp.evaluate(socket_expression(port), session_id)
                assert_socket_result(second)
                if cdp.exceptions:
                    raise AssertionError("Browser runtime exception was reported")
                result = {
                    "browser": name,
                    "version": actual_version,
                    "firstMessage": True,
                    "reconnectMessage": True,
                    "closeCode": 1000,
                }
        finally:
            terminate_process_tree(process, sys.platform)
            if pid_file is not None:
                Path(pid_file).unlink(missing_ok=True)
        after_version, _ = installed_browser(name, executable, expected_architecture, sys.platform)
        result.update(
            validate_running_evidence(
                name,
                actual_version,
                after_version,
                process_architecture,
                expected_architecture,
            )
        )
        result["publisherVerified"] = True
        return result


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--versions", action="store_true")
    parser.add_argument("--pid-file", type=Path)
    args = parser.parse_args()
    expected_architecture = os.environ.get("RUNNER_ARCH") or platform.machine()
    try:
        targets = load_browser_targets(args.config)
    except ValueError as error:
        parser.error(str(error))
    if args.versions:
        for name, (executable, _) in targets.items():
            version, _ = installed_browser(name, executable, expected_architecture, sys.platform)
            print(f"{name}={version}")
        return
    store = SessionStore()
    audit = SecurityAudit()
    context = WebSocketSecurityContext(store, routes={"/live": GRANT}, audit=audit)
    browser_app = SessionGuard(create_browser_app(store), store, audit=audit)

    async def app(scope, receive, send):
        if scope["type"] == "http":

            async def guarded_send(message):
                if (
                    scope["path"] == "/api/v1/session/bootstrap"
                    and message["type"] == "http.response.start"
                ):
                    for name, value in message["headers"]:
                        if name.lower() == b"set-cookie":
                            cookie = value.decode("ascii")
                            session_id = cookie.split("=", 1)[1].split(";", 1)[0]
                            store.grant_read(session_id, GRANT)
                await send(message)

            await browser_app(scope, receive, guarded_send)
            return
        assert scope["type"] == "websocket"
        assert (await receive())["type"] == "websocket.connect"
        await send({"type": "websocket.accept"})
        event = {
            "routeId": GRANT.route_id,
            "resourceId": GRANT.resource_id,
            "worldId": GRANT.world_id,
            "runId": GRANT.run_id,
            "epochId": GRANT.epoch_id,
            "payload": {"ok": True},
        }
        await send({"type": "websocket.send", "text": json.dumps(event)})
        await send({"type": "websocket.close", "code": 1000})

    server = LocalTransportServer(app, websocket_context=context)
    await server.start()
    if server.port is None:
        raise RuntimeError("The local browser test server did not start")
    try:
        for name in targets:
            token = store.issue_bootstrap()
            result = await run_browser(
                name,
                server.port,
                token,
                targets,
                expected_architecture,
                args.pid_file,
            )
            print(json.dumps(result, separators=(",", ":")), flush=True)
    finally:
        print(json.dumps({"auditRecordCount": len(audit.records)}), flush=True)
        store.close()
        await server.stop()


if __name__ == "__main__":
    asyncio.run(main())
