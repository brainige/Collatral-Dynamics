import asyncio
import json
import signal
import subprocess
from pathlib import Path

import browser_websocket_probe as browser_probe
import pytest


def test_debug_websocket_accepts_only_expected_loopback_browser_endpoint():
    url = "ws://127.0.0.1:12345/devtools/browser/abc"
    assert browser_probe.validate_debug_websocket_url(url, 12345) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:12345/devtools/browser/abc",
        "ws://127.0.0.2:12345/devtools/browser/abc",
        "ws://localhost:12345/devtools/browser/abc",
        "ws://127.0.0.1:12346/devtools/browser/abc",
        "ws://user@127.0.0.1:12345/devtools/browser/abc",
        "ws://127.0.0.1:12345/devtools/browser/abc?x=1",
        "ws://127.0.0.1:12345/devtools/browser/abc#fragment",
        "ws://127.0.0.1:12345/devtools",
        "not a URL",
    ],
)
def test_debug_websocket_rejects_wrong_host_port_scheme_credentials_and_path(url):
    with pytest.raises(ValueError, match="unsafe-debug-endpoint"):
        browser_probe.validate_debug_websocket_url(url, 12345)


def test_browser_command_is_tokenless_and_loopback_only():
    canary = "dummy-bootstrap-canary-never-in-argv"
    command = browser_probe.browser_command(Path("/browser"), Path("/profile"))

    assert "about:blank" in command
    assert "--remote-debugging-address=127.0.0.1" in command
    assert canary not in json.dumps(command)
    assert not any("bootstrap" in argument for argument in command)


def test_process_options_are_native_to_the_selected_platform(monkeypatch):
    monkeypatch.delattr(subprocess, "CREATE_NO_WINDOW", raising=False)
    windows = browser_probe.process_options("win32")
    assert windows["creationflags"] == browser_probe.WINDOWS_CREATE_NO_WINDOW
    assert "start_new_session" not in windows
    assert browser_probe.process_options("linux") == {"start_new_session": True}
    assert browser_probe.process_options("darwin") == {"start_new_session": True}
    with pytest.raises(ValueError):
        browser_probe.process_options("other")


def test_running_version_accepts_exact_product_and_brave_file_version_alias():
    browser_probe.assert_running_version(
        "chrome",
        "159.0.8154.58",
        "Google Chrome 159.0.8154.58 (Official Build) (64-bit)",
    )
    browser_probe.assert_running_version(
        "brave",
        "159.1.101.63",
        "Brave 1.101.63 Chromium: 159.0.0.0 (Official Build)",
    )


def test_running_version_rejects_mismatch_without_reflecting_page_text():
    canary = "untrusted-page-text-canary"
    with pytest.raises(RuntimeError, match="browser-version-mismatch") as caught:
        browser_probe.assert_running_version("edge", "1.2.3.4", canary)
    assert canary not in str(caught.value)


def test_running_version_rejects_a_longer_version_with_the_same_prefix():
    with pytest.raises(RuntimeError, match="browser-version-mismatch"):
        browser_probe.assert_running_version(
            "chrome",
            "1.2.3.4",
            "Google Chrome 1.2.3.40 (Official Build)",
        )


def test_cdp_errors_do_not_reflect_browser_supplied_messages():
    class FakeWebSocket:
        async def send(self, _message):
            return None

        async def recv(self):
            return json.dumps({"id": 1, "error": {"message": "secret-browser-canary"}})

    with pytest.raises(RuntimeError, match=r"^CDP Browser\.getVersion failed$") as caught:
        asyncio.run(browser_probe.Cdp(FakeWebSocket()).call("Browser.getVersion"))
    assert "secret-browser-canary" not in str(caught.value)


def test_socket_result_error_does_not_reflect_browser_data():
    with pytest.raises(AssertionError) as caught:
        browser_probe.assert_socket_result({"code": 999, "data": "browser-canary"})
    assert "browser-canary" not in str(caught.value)


class FakeProcess:
    def __init__(self, timeout_first=False):
        self.pid = 321
        self.timeout_first = timeout_first
        self.waits = []

    def poll(self):
        return None

    def wait(self, timeout):
        self.waits.append(timeout)
        if self.timeout_first:
            self.timeout_first = False
            raise subprocess.TimeoutExpired("browser", timeout)
        return 0


def test_windows_cleanup_uses_fixed_taskkill_tree_command(monkeypatch):
    monkeypatch.setenv("SYSTEMROOT", "C:/Windows")
    process = FakeProcess()
    calls = []

    def runner(command):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    browser_probe.terminate_process_tree(process, "win32", runner=runner)

    command = calls[0]
    assert Path(command[0]).name.lower() == "taskkill.exe"
    assert command[1:] == ["/PID", "321", "/T", "/F"]
    assert process.waits == [5]


def test_posix_cleanup_uses_process_group_and_escalates_after_timeout():
    process = FakeProcess(timeout_first=True)
    signals = []

    def kill_group(pid, sent):
        assert pid == 321
        signals.append(sent)

    browser_probe.terminate_process_tree(process, "linux", kill_group=kill_group)

    assert signals == [signal.SIGTERM, browser_probe.POSIX_SIGKILL]
    assert process.waits == [5, 5]


def test_posix_cleanup_still_kills_group_after_leader_exits():
    process = FakeProcess()
    process.poll = lambda: 0
    signals = []
    browser_probe.terminate_process_tree(
        process,
        "linux",
        kill_group=lambda pid, sent: signals.append((pid, sent)),
    )
    assert signals == [(321, signal.SIGTERM), (321, browser_probe.POSIX_SIGKILL)]
    assert process.waits == [5, 5]


class FakeJobApi:
    def __init__(self):
        self.jobs = []
        self.assignments = []
        self.terminated = []
        self.closed = []

    def create(self):
        job = "job-1"
        self.jobs.append(job)
        return job

    def set_kill_on_close(self, job):
        self.jobs.append((job, "kill-on-close"))

    def assign(self, job, process_handle):
        self.assignments.append((job, process_handle))

    def terminate(self, job):
        self.terminated.append(job)

    def close(self, job):
        self.closed.append(job)


def test_windows_job_cleanup_runs_after_leader_exits():
    process = FakeProcess()
    process._handle = 789
    process.poll = lambda: 0
    api = FakeJobApi()
    browser_probe.prepare_process_tree(process, "win32", job_api=api)

    browser_probe.terminate_process_tree(process, "win32", job_api=api)

    assert api.assignments == [("job-1", 789)]
    assert api.terminated == ["job-1"]
    assert api.closed == ["job-1"]
    assert process.waits == [5]
