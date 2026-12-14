import ast
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import browser_websocket_probe as browser_probe
import os_launch_probe
import pytest


def test_every_published_python_test_and_helper_parses():
    test_root = Path(__file__).resolve().parents[1]
    paths = sorted(test_root.rglob("*.py"))
    assert paths
    for path in paths:
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_browser_targets_come_from_external_config_in_stable_order(tmp_path):
    entry = {"executable": sys.executable, "version": "1.2.3.4"}
    config = tmp_path / "browser-targets.json"
    config.write_text(
        json.dumps({"brave": entry, "edge": entry, "chrome": entry}), encoding="utf-8"
    )

    targets = browser_probe.load_browser_targets(config)

    assert list(targets) == ["chrome", "edge", "brave"]
    assert targets["chrome"] == (Path(sys.executable), "1.2.3.4")


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {},
        {"firefox": {"executable": sys.executable, "version": "1.2.3.4"}},
        {"chrome": {"executable": "relative.exe", "version": "1.2.3.4"}},
        {"chrome": {"executable": sys.executable, "version": "1.2.3"}},
        {
            "chrome": {
                "executable": sys.executable,
                "version": "1.2.3.4",
                "unexpected": True,
            }
        },
    ],
)
def test_browser_config_rejects_unknown_or_ambiguous_targets(tmp_path, payload):
    config = tmp_path / "browser-targets.json"
    config.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError):
        browser_probe.load_browser_targets(config)


def test_debug_version_request_has_timeout_and_closes_response(monkeypatch):
    class FakeResponse:
        closed = False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.closed = True

        def read(self, _size=-1):
            return b'{"webSocketDebuggerUrl":"ws://127.0.0.1:12345/devtools/browser/abc"}'

    response = FakeResponse()
    observed = {}

    def fake_urlopen(url, *, timeout):
        observed["url"] = url
        observed["timeout"] = timeout
        return response

    monkeypatch.setattr(browser_probe.urllib.request, "urlopen", fake_urlopen)

    result = asyncio.run(browser_probe.read_debug_websocket_url(12345))

    assert result == "ws://127.0.0.1:12345/devtools/browser/abc"
    assert observed == {
        "url": "http://127.0.0.1:12345/json/version",
        "timeout": 5,
    }
    assert response.closed is True


@pytest.mark.skipif(os.name != "nt", reason="The process probe requires Windows")
def test_os_probe_uses_sibling_script_without_overriding_execution_policy(monkeypatch):
    observed = {}

    def fake_run(command, **kwargs):
        observed["command"] = command
        observed["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            command, 0, stdout='{"matching_process_count":0}', stderr=""
        )

    monkeypatch.setattr(os_launch_probe.subprocess, "run", fake_run)

    result = os_launch_probe.command_line_facts(32123, "dummy-token")

    command = observed["command"]
    script = Path(command[command.index("-File") + 1])
    assert script == Path(os_launch_probe.__file__).with_name("process_facts.ps1")
    assert command[0] == str(
        Path(os.environ["SYSTEMROOT"])
        / "System32"
        / "WindowsPowerShell"
        / "v1.0"
        / "powershell.exe"
    )
    assert "-ExecutionPolicy" not in command
    assert observed["kwargs"]["timeout"] == 20
    assert result["process_query_ok"] is True
