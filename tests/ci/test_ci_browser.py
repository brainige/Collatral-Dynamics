import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from ci_browser import (
    discover_executable,
    minimal_environment,
    parse_probe_output,
    run_probe,
    validate_probe_result,
)
from ci_policy import CiPolicyError


def result(browser="chrome", version="159.0.8154.58", architecture="x64"):
    return {
        "browser": browser,
        "version": version,
        "architecture": architecture,
        "versionStable": True,
        "runningArchitectureVerified": True,
        "publisherVerified": True,
        "firstMessage": True,
        "reconnectMessage": True,
        "closeCode": 1000,
    }


def test_discovery_uses_named_product_not_a_substitute(tmp_path):
    expected = tmp_path / "google-chrome-stable"
    expected.write_bytes(b"browser")

    def which(name):
        return str(expected) if name == "google-chrome-stable" else None

    assert discover_executable("chrome", "linux", which=which) == expected
    with pytest.raises(CiPolicyError, match="browser-not-found"):
        discover_executable("edge", "linux", which=lambda _name: None)


def test_discovery_uses_official_macos_bundle_paths():
    path = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    assert (
        discover_executable("chrome", "darwin", exists=lambda candidate: candidate == path) == path
    )


def test_discovery_uses_windows_install_roots_without_dumping_environment():
    root = Path(os.environ.get("PROGRAMFILES", "C:/Program Files"))
    candidate = root / "Google" / "Chrome" / "Application" / "chrome.exe"
    discovered = discover_executable(
        "chrome",
        "win32",
        environ={"ProgramFiles": str(root)},
        exists=lambda path: path == candidate,
    )
    assert discovered == candidate


def test_minimal_environment_has_an_allowlist_and_never_passes_secret_values(monkeypatch):
    monkeypatch.setenv("COLLATRAL_TEST_SECRET", "must-not-pass")
    monkeypatch.setenv("PATH", "/safe/bin")
    monkeypatch.setenv("RUNNER_ARCH", "X64")
    env = minimal_environment("x64")
    assert env["PATH"] == "/safe/bin"
    assert env["RUNNER_ARCH"] == "x64"
    assert "COLLATRAL_TEST_SECRET" not in env
    assert Path(env["PYTHONPATH"]) == Path(__file__).resolve().parents[2]


def test_probe_output_parser_accepts_only_one_browser_result_and_audit_count():
    output = json.dumps(result()) + "\n" + json.dumps({"auditRecordCount": 2}) + "\n"
    parsed = parse_probe_output(output, "chrome")
    assert parsed["browser"] == "chrome"
    assert parsed["auditRecordCount"] == 2


def test_probe_output_parser_rejects_text_extra_results_and_canaries():
    canary = "bootstrap-token-canary"
    with pytest.raises(CiPolicyError, match="browser-probe-output-invalid"):
        parse_probe_output(canary, "chrome")
    with pytest.raises(CiPolicyError, match="browser-probe-output-invalid"):
        parse_probe_output(json.dumps(result()) + "\n" + json.dumps(result()), "chrome")


def test_result_validation_requires_every_real_evidence_field():
    assert validate_probe_result(result(), "chrome", "159.0.8154.58", "x64")["closeCode"] == 1000
    for key in (
        "versionStable",
        "runningArchitectureVerified",
        "publisherVerified",
        "firstMessage",
        "reconnectMessage",
    ):
        with pytest.raises(CiPolicyError, match="browser-evidence-missing"):
            validate_probe_result({**result(), key: False}, "chrome", "159.0.8154.58", "x64")
    with pytest.raises(CiPolicyError, match="browser-evidence-missing"):
        validate_probe_result(result(version="1.2.3.4"), "chrome", "159.0.8154.58", "x64")


def test_run_probe_uses_real_consumer_and_writes_only_summary(tmp_path, monkeypatch):
    output_dir = tmp_path / "output"
    calls = []
    monkeypatch.setattr("ci_browser.terminate_process_tree", lambda *_: None)

    class FakeProcess:
        def __init__(self, command, **_kwargs):
            calls.append(command)
            self.pid = 123

        def communicate(self, timeout):
            assert timeout > 0
            return json.dumps(result()) + "\n" + json.dumps({"auditRecordCount": 2}), ""

        def poll(self):
            return 0

    summary = run_probe(
        "chrome",
        "159.0.8154.58",
        "x64",
        output_dir,
        executable=Path("/browser"),
        popen_factory=FakeProcess,
        platform_name="linux",
    )
    assert summary["browser"] == "chrome"
    assert summary["auditRecordCount"] == 2
    assert summary["browserTestExecuted"] is True
    assert not (output_dir / "probe-stdout.txt").exists()
    assert not (output_dir / "probe-stderr.txt").exists()
    assert calls[0][0] == sys.executable
    config_index = calls[0].index("--config") + 1
    assert calls[0][config_index] == str(output_dir / "browser-target.json")
    pid_index = calls[0].index("--pid-file") + 1
    assert calls[0][pid_index] == str(output_dir / "browser-process.pid")
    config = json.loads((output_dir / "browser-target.json").read_text(encoding="utf-8"))
    assert config["chrome"]["version"] == "159.0.8154.58"
    assert set(config) == {"chrome"}


def test_outer_timeout_kills_separate_browser_session_before_controller(tmp_path, monkeypatch):
    class TimeoutProcess:
        def __init__(self, command, **_kwargs):
            self.pid = 123
            self.command = command

        def communicate(self, timeout):
            assert timeout > 0
            pid_file = Path(self.command[self.command.index("--pid-file") + 1])
            pid_file.write_text("321", encoding="ascii")
            raise subprocess.TimeoutExpired("probe", 1)

    terminated = []
    monkeypatch.setattr(
        "ci_browser.terminate_process_tree",
        lambda process, _platform: terminated.append(process.pid),
    )

    with pytest.raises(CiPolicyError, match="browser-probe-timeout"):
        run_probe(
            "chrome",
            "159.0.8154.58",
            "x64",
            tmp_path,
            executable=Path("/browser"),
            popen_factory=TimeoutProcess,
            platform_name="linux",
        )

    assert terminated == [321, 123]
