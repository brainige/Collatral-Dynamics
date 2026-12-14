"""Install only verified named browsers in disposable CI runners."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for directory in (ROOT, ROOT / "tests" / "platform-security"):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from browser_identity import (  # noqa: E402
    installed_browser,
    normalise_architecture,
    validate_signature_subject,
)
from ci_brave_checksums import ASSETS  # noqa: E402
from ci_browser import discover_executable  # noqa: E402
from ci_download import open_download  # noqa: E402
from ci_policy import CORE_BY_ID, CiPolicyError  # noqa: E402

BRAVE_RELEASE = "1.101.63"
GOOGLE_FINGERPRINT = "EB4C1BFD4F042F6DDDCC EC917721F63BD38B4796".replace(" ", "")
GOOGLE_KEY_URL = "https://dl.google.com/linux/linux_signing_key.pub"
RELEASE_PREFIX = "https://github.com/brave/brave-browser/releases/download/v1.101.63/"


def sha256_file(path, expected_digest):
    """Stream a large asset and require its exact digest."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    if actual != expected_digest:
        raise CiPolicyError("asset-sha256-mismatch")
    return actual


def _download(url, destination, expected_digest=None, max_bytes=500 * 1024 * 1024):
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    digest = hashlib.sha256()
    try:
        with open_download(url, timeout=60) as response, temporary.open("wb") as stream:
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise CiPolicyError("browser-download-failed")
                digest.update(chunk)
                stream.write(chunk)
        if expected_digest is not None and digest.hexdigest() != expected_digest:
            raise CiPolicyError("asset-sha256-mismatch")
        temporary.replace(destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    if expected_digest is not None:
        sha256_file(destination, expected_digest)
    return destination


def _run(command, timeout=300):
    completed = subprocess.run(  # noqa: S603 - fixed installer/package-manager commands
        command,
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
    )
    if completed.returncode != 0:
        raise CiPolicyError("browser-install-failed")


def _run_output(command, timeout=30):
    completed = subprocess.run(  # noqa: S603 - fixed metadata/signature commands
        command,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
    )
    if completed.returncode != 0:
        raise CiPolicyError("browser-identity-mismatch")
    return completed.stdout


def parse_deb_metadata(metadata, expected_architecture):
    values = {}
    for line in metadata.splitlines():
        if ": " in line:
            key, value = line.split(": ", 1)
            values[key] = value
    if values.get("Package") != "brave-browser":
        raise CiPolicyError("browser-identity-mismatch")
    version = values.get("Version", "")
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+){2,3})(?:-[0-9A-Za-z.+~]+)?", version)
    if match is None:
        raise CiPolicyError("browser-version-mismatch")
    architecture = normalise_architecture(values.get("Architecture", ""))
    if architecture != normalise_architecture(expected_architecture):
        raise CiPolicyError("binary-architecture-mismatch")
    return match.group(1), architecture


def write_executable_environment(executable, destination=None):
    """Expose only the final executable path to the later probe step."""
    destination = os.environ.get("GITHUB_ENV") if destination is None else destination
    if not destination:
        return
    value = str(executable)
    if "\n" in value or "\r" in value:
        raise CiPolicyError("browser-identity-mismatch")
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(f"BROWSER_EXECUTABLE={value}\n")


def _install_brave(lane, output_dir):
    asset = ASSETS[lane]
    output_dir = Path(output_dir)
    asset_path = _download(
        RELEASE_PREFIX + asset["name"], output_dir / asset["name"], asset["digest"]
    )
    platform_name = sys.platform
    if platform_name == "win32":
        system_root = os.environ.get("SYSTEMROOT")
        if not system_root:
            raise CiPolicyError("browser-signature-mismatch")
        powershell = (
            Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        )
        script = ROOT / "tests" / "platform-security" / "browser_signature.ps1"
        output = _run_output(
            [
                str(powershell),
                "-NoProfile",
                "-NonInteractive",
                "-File",
                str(script),
                str(asset_path),
            ]
        )
        evidence = json.loads(output)
        validate_signature_subject("brave", evidence.get("Status"), evidence.get("Subject"))
        _run([str(asset_path)], timeout=600)
    elif platform_name == "linux":
        metadata = _run_output(
            ["/usr/bin/dpkg-deb", "-f", str(asset_path), "Package", "Version", "Architecture"]
        )
        parse_deb_metadata(metadata, CORE_BY_ID[lane].arch)
        _run(["sudo", "-n", "apt-get", "install", "-y", str(asset_path)], timeout=600)
    elif platform_name == "darwin":
        mount = output_dir / "mounted"
        applications = output_dir / "Applications"
        mount.mkdir(parents=True, exist_ok=True)
        applications.mkdir(parents=True, exist_ok=True)
        destination = applications / "Brave Browser.app"
        if destination.exists():
            raise CiPolicyError("browser-install-failed")
        _run(
            [
                "/usr/bin/hdiutil",
                "attach",
                str(asset_path),
                "-mountpoint",
                str(mount),
                "-nobrowse",
                "-readonly",
            ]
        )
        try:
            _run(["/bin/cp", "-R", str(mount / "Brave Browser.app"), str(destination)])
        finally:
            _run(["/usr/bin/hdiutil", "detach", str(mount)])
        _run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(destination)])
        return destination / "Contents" / "MacOS" / "Brave Browser"
    else:
        raise CiPolicyError("unsupported-browser-platform")
    return discover_executable("brave", platform_name)


def _install_chrome_arm64(output_dir):
    """Use Google's signed ARM64 repository with a verified dedicated key."""
    if sys.platform != "linux":
        raise CiPolicyError("unsupported-browser-platform")
    output_dir = Path(output_dir)
    key_path = _download(GOOGLE_KEY_URL, output_dir / "google-signing-key.asc", max_bytes=16384)
    gpg = shutil.which("gpg")
    if not gpg:
        raise CiPolicyError("gpg-not-found")
    home = output_dir / "gnupg"
    home.mkdir(mode=0o700, exist_ok=True)
    fingerprints = _run_output(
        [gpg, "--batch", "--homedir", str(home), "--with-colons", "--show-keys", str(key_path)]
    )
    if f"fpr:::::::::{GOOGLE_FINGERPRINT}:" not in fingerprints:
        raise CiPolicyError("google-key-fingerprint-mismatch")
    _run(["sudo", "-n", "install", "-m", "0755", "-d", "/etc/apt/keyrings"])
    _run(
        [
            "sudo",
            "-n",
            "install",
            "-m",
            "0644",
            str(key_path),
            "/etc/apt/keyrings/google-chrome.asc",
        ]
    )
    source = output_dir / "google-chrome.list"
    source.write_text(
        "deb [arch=arm64 signed-by=/etc/apt/keyrings/google-chrome.asc] "
        "https://dl.google.com/linux/chrome/deb/ stable main\n",
        encoding="utf-8",
        newline="\n",
    )
    _run(
        [
            "sudo",
            "-n",
            "install",
            "-m",
            "0644",
            str(source),
            "/etc/apt/sources.list.d/google-chrome.list",
        ]
    )
    _run(["sudo", "-n", "apt-get", "update"], timeout=600)
    _run(["sudo", "-n", "apt-get", "install", "-y", "google-chrome-stable"], timeout=600)
    return discover_executable("chrome", "linux")


def ensure_browser(
    browser,
    lane,
    output_dir,
    *,
    platform_name=None,
    discoverer=None,
    inspector=None,
    install_brave_fn=None,
    install_chrome_arm64_fn=None,
):
    """Use a valid preinstalled browser or install only the approved named target."""
    platform_name = sys.platform if platform_name is None else platform_name
    discoverer = discover_executable if discoverer is None else discoverer
    inspector = installed_browser if inspector is None else inspector
    install_brave_fn = _install_brave if install_brave_fn is None else install_brave_fn
    install_chrome_arm64_fn = (
        _install_chrome_arm64 if install_chrome_arm64_fn is None else install_chrome_arm64_fn
    )
    expected_architecture = CORE_BY_ID[lane].arch
    try:
        executable = discoverer(browser, platform_name)
        version, _ = inspector(browser, executable, expected_architecture, platform_name)
        if browser != "brave" or version in {BRAVE_RELEASE, "159.1.101.63"}:
            write_executable_environment(executable)
            return {
                "browser": browser,
                "lane": lane,
                "status": "preinstalled",
                "version": version,
                "executable": str(executable),
            }
    except CiPolicyError as error:
        if str(error) != "browser-not-found":
            raise
    if browser == "brave":
        executable = install_brave_fn(lane, output_dir)
    elif browser == "chrome" and lane == "linux-arm64":
        executable = install_chrome_arm64_fn(output_dir)
    else:
        raise CiPolicyError("browser-not-found")
    version, _ = inspector(browser, executable, expected_architecture, platform_name)
    if browser == "brave" and version not in {BRAVE_RELEASE, "159.1.101.63"}:
        raise CiPolicyError("browser-version-mismatch")
    write_executable_environment(executable)
    summary = {
        "browser": browser,
        "lane": lane,
        "status": "installed",
        "version": version,
        "executable": str(executable),
    }
    if browser == "brave":
        summary["asset"] = ASSETS[lane]["name"]
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", required=True)
    parser.add_argument("--lane", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        summary = ensure_browser(args.browser, args.lane, args.output_dir)
    except (CiPolicyError, RuntimeError, OSError) as error:
        code = str(error) if isinstance(error, CiPolicyError) else "browser-install-error"
        parser.exit(1, f"Browser install failed: {code}\n")
    print(json.dumps({key: value for key, value in summary.items() if key != "executable"}))


if __name__ == "__main__":
    main()
