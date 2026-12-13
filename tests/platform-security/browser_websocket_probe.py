"""Real-browser WebSocket acceptance using isolated temporary profiles."""

import argparse
import asyncio
import ctypes
import json
import struct
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

import websockets

from backend.security.audit import SecurityAudit
from backend.security.browser import create_browser_app
from backend.security.launch import LocalTransportServer
from backend.security.sessions import SessionGuard, SessionStore
from backend.security.websocket import ReadGrant, WebSocketSecurityContext

BROWSER_NAMES = ("chrome", "edge", "brave")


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


def file_version(path: Path) -> str:
    """Read a Windows file version without a script shell or private data."""
    size = ctypes.windll.version.GetFileVersionInfoSizeW(str(path), None)
    if not size:
        raise RuntimeError(f"No version metadata for {path}")
    buffer = ctypes.create_string_buffer(size)
    if not ctypes.windll.version.GetFileVersionInfoW(str(path), 0, size, buffer):
        raise RuntimeError(f"Cannot read version metadata for {path}")
    value = ctypes.c_void_p()
    length = ctypes.c_uint()
    if not ctypes.windll.version.VerQueryValueW(
        buffer, "\\", ctypes.byref(value), ctypes.byref(length)
    ):
        raise RuntimeError(f"Cannot decode version metadata for {path}")
    fields = struct.unpack("13I", ctypes.string_at(value, 52))
    version_ms, version_ls = fields[2:4]
    return f"{version_ms >> 16}.{version_ms & 0xFFFF}.{version_ls >> 16}.{version_ls & 0xFFFF}"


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
                    raise RuntimeError(
                        f"CDP {method} failed: {response['error'].get('message', 'unknown')}"
                    )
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
        raise AssertionError(f"Unexpected WebSocket result: {result}")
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
            lines = port_file.read_text().splitlines()
            if lines and lines[0].isdigit():
                return int(lines[0])
        await asyncio.sleep(0.1)
    raise RuntimeError("Browser debugging port was not created")


async def read_debug_websocket_url(debug_port: int) -> str:
    version_url = f"http://127.0.0.1:{debug_port}/json/version"

    def read_url():
        with urllib.request.urlopen(version_url, timeout=5) as response:
            return json.loads(response.read())["webSocketDebuggerUrl"]

    return await asyncio.to_thread(read_url)


async def run_browser(name: str, port: int, token: str, targets) -> dict:
    executable, expected_version = targets[name]
    actual_version = file_version(executable)
    if actual_version != expected_version:
        raise RuntimeError(f"{name} version {actual_version} != approved {expected_version}")
    with tempfile.TemporaryDirectory(prefix=f"collatral-{name}-") as profile_name:
        command = [
            str(executable),
            "--headless=new",
            "--remote-debugging-port=0",
            f"--user-data-dir={profile_name}",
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
        process = subprocess.Popen(  # noqa: S603 - fixed local browser and argv only
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        try:
            debug_port = await wait_for_debug_port(Path(profile_name))
            browser_ws = await read_debug_websocket_url(debug_port)
            async with websockets.connect(browser_ws, ping_interval=None) as websocket:
                cdp = Cdp(websocket)
                target = await cdp.call(
                    "Target.createTarget",
                    {"url": f"http://127.0.0.1:{port}/"},
                )
                attached = await cdp.call(
                    "Target.attachToTarget",
                    {"targetId": target["targetId"], "flatten": True},
                )
                session_id = attached["sessionId"]
                await cdp.call("Page.enable", session_id=session_id)
                await cdp.call("Runtime.enable", session_id=session_id)
                await asyncio.sleep(0.2)
                first = await cdp.evaluate(socket_expression(port, token), session_id)
                assert_socket_result(first)
                await cdp.call("Page.navigate", {"url": "about:blank"}, session_id)
                await asyncio.sleep(0.15)
                await cdp.call(
                    "Page.navigate",
                    {"url": f"http://127.0.0.1:{port}/"},
                    session_id,
                )
                await asyncio.sleep(0.2)
                second = await cdp.evaluate(socket_expression(port), session_id)
                assert_socket_result(second)
                if cdp.exceptions:
                    raise AssertionError("Browser runtime exception was reported")
                return {
                    "browser": name,
                    "version": actual_version,
                    "firstMessage": True,
                    "reconnectMessage": True,
                    "closeCode": 1000,
                }
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--versions", action="store_true")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("The real-browser probe requires Windows")
    try:
        targets = load_browser_targets(args.config)
    except ValueError as error:
        parser.error(str(error))
    if args.versions:
        for name, (executable, _) in targets.items():
            print(f"{name}={file_version(executable)}")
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
            result = await run_browser(name, server.port, token, targets)
            print(json.dumps(result, separators=(",", ":")), flush=True)
    finally:
        print("AUDIT", [record.fields for record in audit.records], flush=True)
        store.close()
        await server.stop()


if __name__ == "__main__":
    asyncio.run(main())
