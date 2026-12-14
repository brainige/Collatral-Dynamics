"""Run exactly one real browser probe and publish only validated JSON evidence."""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for directory in (ROOT, ROOT / "tests" / "platform-security"):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from browser_identity import installed_browser, normalise_architecture  # noqa: E402
from browser_websocket_probe import (  # noqa: E402
    prepare_process_tree,
    process_options,
    terminate_process_tree,
)
from ci_policy import CiPolicyError  # noqa: E402

LINUX_COMMANDS = {
    "chrome": ("google-chrome-stable", "google-chrome"),
    "edge": ("microsoft-edge-stable", "microsoft-edge"),
    "brave": ("brave-browser",),
}
WINDOWS_RELATIVE = {
    "chrome": Path("Google/Chrome/Application/chrome.exe"),
    "edge": Path("Microsoft/Edge/Application/msedge.exe"),
    "brave": Path("BraveSoftware/Brave-Browser/Application/brave.exe"),
}
MACOS_PATHS = {
    "chrome": Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
    "edge": Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
    "brave": Path("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
}
RESULT_FLAGS = (
    "versionStable",
    "runningArchitectureVerified",
    "publisherVerified",
    "firstMessage",
    "reconnectMessage",
)
ALLOWED_RESULT_KEYS = {
    "browser",
    "version",
    "architecture",
    "closeCode",
    "auditRecordCount",
    *RESULT_FLAGS,
}


def discover_executable(browser, platform_name, *, which=None, exists=None, environ=None):
    """Resolve only the named official browser; never substitute Chromium."""
    which = shutil.which if which is None else which
    exists = (lambda path: path.is_file()) if exists is None else exists
    environ = os.environ if environ is None else environ
    candidates = []
    if platform_name == "linux":
        for command in LINUX_COMMANDS[browser]:
            found = which(command)
            if found:
                candidates.append(Path(found))
    elif platform_name == "win32":
        roots = [
            environ.get("ProgramFiles"),
            environ.get("ProgramFiles(x86)"),
            environ.get("LOCALAPPDATA"),
        ]
        candidates = [Path(root) / WINDOWS_RELATIVE[browser] for root in roots if root]
    elif platform_name == "darwin":
        candidates = [MACOS_PATHS[browser]]
    else:
        raise CiPolicyError("unsupported-browser-platform")
    for candidate in candidates:
        if exists(candidate):
            return candidate
    raise CiPolicyError("browser-not-found")


def minimal_environment(expected_architecture):
    """Pass only launch necessities, never the complete CI secret-bearing environment."""
    expected_architecture = normalise_architecture(expected_architecture)
    names = {
        "PATH",
        "HOME",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
        "SYSTEMROOT",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "LOCALAPPDATA",
    }
    environment = {name: os.environ[name] for name in names if name in os.environ}
    environment["PYTHONPATH"] = str(ROOT)
    environment["RUNNER_ARCH"] = expected_architecture
    return environment


def parse_probe_output(output, browser):
    """Parse only the expected small JSON lines; never publish raw output."""
    if not isinstance(output, str) or len(output) > 65536 or "bootstrap" in output.lower():
        raise CiPolicyError("browser-probe-output-invalid")
    records = []
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            raise CiPolicyError("browser-probe-output-invalid") from None
        if not isinstance(record, dict):
            raise CiPolicyError("browser-probe-output-invalid")
        records.append(record)
    results = [record for record in records if "browser" in record]
    audits = [record for record in records if set(record) == {"auditRecordCount"}]
    if len(results) != 1 or len(results) + len(audits) != len(records) or len(audits) > 1:
        raise CiPolicyError("browser-probe-output-invalid")
    result = results[0]
    if set(result) - ALLOWED_RESULT_KEYS or result.get("browser") != browser:
        raise CiPolicyError("browser-probe-output-invalid")
    if audits:
        count = audits[0]["auditRecordCount"]
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise CiPolicyError("browser-probe-output-invalid")
        result["auditRecordCount"] = count
    return result


def validate_probe_result(result, browser, expected_version, expected_architecture):
    expected_architecture = normalise_architecture(expected_architecture)
    if (
        result.get("browser") != browser
        or result.get("version") != expected_version
        or result.get("architecture") != expected_architecture
        or result.get("closeCode") != 1000
        or any(result.get(flag) is not True for flag in RESULT_FLAGS)
    ):
        raise CiPolicyError("browser-evidence-missing")
    return result


def _write_summary(path, summary):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(path)


class _ProcessReference:
    def __init__(self, pid):
        self.pid = pid

    def poll(self):
        return None

    def wait(self, _timeout):
        return 0


def _browser_pid(pid_file):
    try:
        value = Path(pid_file).read_text(encoding="ascii").strip()
    except OSError:
        return None
    if not value or len(value) > 20 or not value.isdigit():
        return None
    return int(value)


def cleanup_timed_out_probe(process, platform_name, pid_file):
    """Kill the browser's separate session before the controller's own tree."""
    if platform_name in {"linux", "darwin"}:
        browser_pid = _browser_pid(pid_file)
        if browser_pid is not None:
            terminate_process_tree(_ProcessReference(browser_pid), platform_name)
    terminate_process_tree(process, platform_name)


def run_probe(
    browser,
    expected_version,
    expected_architecture,
    output_dir,
    *,
    executable=None,
    popen_factory=None,
    platform_name=None,
):
    """Execute one isolated probe; raw stdout/stderr stays in memory and is discarded."""
    platform_name = sys.platform if platform_name is None else platform_name
    executable = (
        discover_executable(browser, platform_name) if executable is None else Path(executable)
    )
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    config_path = output_dir / "browser-target.json"
    config_path.write_text(
        json.dumps(
            {
                browser: {
                    "executable": str(executable),
                    "version": expected_version,
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    pid_file = output_dir / "browser-process.pid"
    command = [
        sys.executable,
        str(ROOT / "tests" / "platform-security" / "browser_websocket_probe.py"),
        "--config",
        str(config_path),
        "--pid-file",
        str(pid_file),
    ]
    factory = subprocess.Popen if popen_factory is None else popen_factory
    process = factory(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=minimal_environment(expected_architecture),
        **process_options(platform_name),
    )
    prepare_process_tree(process, platform_name)
    try:
        stdout, _stderr = process.communicate(timeout=180)
    except subprocess.TimeoutExpired:
        cleanup_timed_out_probe(process, platform_name, pid_file)
        raise CiPolicyError("browser-probe-timeout") from None
    terminate_process_tree(process, platform_name)
    if process.poll() != 0:
        raise CiPolicyError("browser-probe-failed")
    result = validate_probe_result(
        parse_probe_output(stdout, browser),
        browser,
        expected_version,
        expected_architecture,
    )
    result["browserTestExecuted"] = True
    _write_summary(output_dir / "browser-summary.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", required=True)
    parser.add_argument("--expected-arch", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--executable", type=Path)
    args = parser.parse_args()
    try:
        executable = args.executable or discover_executable(args.browser, sys.platform)
        version, _ = installed_browser(args.browser, executable, args.expected_arch, sys.platform)
        summary = run_probe(
            args.browser,
            version,
            args.expected_arch,
            args.output_dir,
            executable=executable,
        )
    except (CiPolicyError, RuntimeError, OSError) as error:
        code = str(error) if isinstance(error, CiPolicyError) else "browser-controller-error"
        parser.exit(1, f"Browser check failed: {code}\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
