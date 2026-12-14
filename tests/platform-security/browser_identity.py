"""Browser product, version, publisher, and native-architecture evidence."""

import ctypes
import json
import os
import plistlib
import re
import struct
import subprocess
import sys
from ctypes import wintypes
from pathlib import Path

PACKAGE_IDS = {
    "chrome": "google-chrome-stable",
    "edge": "microsoft-edge-stable",
    "brave": "brave-browser",
}
BUNDLE_IDS = {
    "chrome": "com.google.Chrome",
    "edge": "com.microsoft.edgemac",
    "brave": "com.brave.Browser",
}
MAC_TEAM_IDS = {
    "chrome": "EQHXZ8M8AV",
    "edge": "UBF8T346G9",
    "brave": "KL8N8XSYF4",
}
SIGNER_MARKERS = {
    "chrome": "Google LLC",
    "edge": "Microsoft Corporation",
    "brave": "Brave Software",
}
BROWSER_NAMES = frozenset(PACKAGE_IDS)


def normalise_architecture(value):
    if not isinstance(value, str):
        raise RuntimeError("binary-architecture-mismatch")
    architecture = {
        "x64": "x64",
        "x86_64": "x64",
        "amd64": "x64",
        "arm64": "arm64",
        "aarch64": "arm64",
    }.get(value.strip().lower())
    if architecture is None:
        raise RuntimeError("binary-architecture-mismatch")
    return architecture


def parse_pe_architecture(data):
    """Read the machine field from a real PE/COFF executable header."""
    if not isinstance(data, bytes) or len(data) < 64 or data[:2] != b"MZ":
        raise RuntimeError("binary-architecture-mismatch")
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if offset + 6 > len(data) or data[offset : offset + 4] != b"PE\0\0":
        raise RuntimeError("binary-architecture-mismatch")
    machine = struct.unpack_from("<H", data, offset + 4)[0]
    if machine == 0x8664:
        return "x64"
    if machine == 0xAA64:
        return "arm64"
    raise RuntimeError("binary-architecture-mismatch")


def parse_elf_architecture(data):
    """Read the machine field from a real 64-bit ELF executable."""
    if not isinstance(data, bytes) or len(data) < 64 or data[:4] != b"\x7fELF":
        raise RuntimeError("binary-architecture-mismatch")
    if data[4] != 2 or data[5] not in {1, 2}:
        raise RuntimeError("binary-architecture-mismatch")
    endian = "<" if data[5] == 1 else ">"
    machine = struct.unpack_from(endian + "H", data, 18)[0]
    if machine == 62:
        return "x64"
    if machine == 183:
        return "arm64"
    raise RuntimeError("binary-architecture-mismatch")


def _version(browser, value):
    if browser not in BROWSER_NAMES or not isinstance(value, str):
        raise RuntimeError("browser-version-mismatch")
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}", value) is None:
        raise RuntimeError("browser-version-mismatch")
    if browser in {"chrome", "edge"} and value.count(".") != 3:
        raise RuntimeError("browser-version-mismatch")
    return value


def validate_linux_package(browser, package, version, architecture):
    if browser not in BROWSER_NAMES or package != PACKAGE_IDS[browser]:
        raise RuntimeError("browser-identity-mismatch")
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+){2,3})(?:-[0-9A-Za-z.+~]+)?", version or "")
    if match is None:
        raise RuntimeError("browser-version-mismatch")
    return _version(browser, match.group(1)), normalise_architecture(architecture)


def validate_bundle_metadata(browser, bundle_id, version):
    if browser not in BROWSER_NAMES or bundle_id != BUNDLE_IDS[browser]:
        raise RuntimeError("browser-identity-mismatch")
    return _version(browser, version)


def validate_signature_subject(browser, status, subject):
    if (
        browser not in BROWSER_NAMES
        or status != "Valid"
        or not isinstance(subject, str)
        or SIGNER_MARKERS[browser] not in subject
    ):
        raise RuntimeError("browser-signature-mismatch")


def validate_macos_signing(browser, details):
    """Require the exact Apple bundle, Developer ID team, and signing authority."""
    if browser not in BROWSER_NAMES or not isinstance(details, str) or len(details) > 65536:
        raise RuntimeError("browser-signature-mismatch")
    fields = {}
    authorities = []
    for line in details.splitlines():
        key, separator, value = line.partition("=")
        if not separator:
            continue
        if key == "Authority":
            authorities.append(value)
        elif key in {"Identifier", "TeamIdentifier"}:
            if key in fields:
                raise RuntimeError("browser-signature-mismatch")
            fields[key] = value
    if fields.get("Identifier") != BUNDLE_IDS[browser]:
        raise RuntimeError("browser-signature-mismatch")
    team = MAC_TEAM_IDS[browser]
    if fields.get("TeamIdentifier") != team:
        raise RuntimeError("browser-signature-mismatch")
    if not any(
        authority.startswith("Developer ID Application: ") and SIGNER_MARKERS[browser] in authority
        for authority in authorities
    ):
        raise RuntimeError("browser-signature-mismatch")
    return team


def validate_running_evidence(browser, before, after, process_architecture, expected_architecture):
    """Return only non-sensitive facts after checking stability and native execution."""
    before = _version(browser, before)
    after = _version(browser, after)
    if before != after:
        raise RuntimeError("browser-version-changed-during-test")
    process_architecture = normalise_architecture(process_architecture)
    expected_architecture = normalise_architecture(expected_architecture)
    if process_architecture != expected_architecture:
        raise RuntimeError("binary-architecture-mismatch")
    return {
        "browser": browser,
        "version": before,
        "architecture": process_architecture,
        "versionStable": True,
        "runningArchitectureVerified": True,
    }


def _run_completed(command):
    completed = subprocess.run(  # noqa: S603 - fixed OS tools and validated package/browser IDs
        command,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    if completed.returncode != 0:
        raise RuntimeError("browser-identity-mismatch")
    return completed


def _run(command):
    return _run_completed(command).stdout


def _run_with_stderr(command):
    """Read codesign details, which Apple writes to stderr."""
    completed = _run_completed(command)
    return completed.stdout + completed.stderr


def _windows_file_version(path):
    size = ctypes.windll.version.GetFileVersionInfoSizeW(str(path), None)
    if not size:
        raise RuntimeError("browser-version-mismatch")
    buffer = ctypes.create_string_buffer(size)
    if not ctypes.windll.version.GetFileVersionInfoW(str(path), 0, size, buffer):
        raise RuntimeError("browser-version-mismatch")
    value = ctypes.c_void_p()
    length = ctypes.c_uint()
    if not ctypes.windll.version.VerQueryValueW(
        buffer, "\\", ctypes.byref(value), ctypes.byref(length)
    ):
        raise RuntimeError("browser-version-mismatch")
    fields = struct.unpack("13I", ctypes.string_at(value, 52))
    version_ms, version_ls = fields[2:4]
    return f"{version_ms >> 16}.{version_ms & 0xFFFF}.{version_ls >> 16}.{version_ls & 0xFFFF}"


def _windows_installed(browser, path):
    path = Path(path).resolve(strict=True)
    with path.open("rb") as stream:
        architecture = parse_pe_architecture(stream.read(4096))
    version = _version(browser, _windows_file_version(path))
    system_root = os.environ.get("SYSTEMROOT")
    if not system_root:
        raise RuntimeError("browser-signature-mismatch")
    powershell = Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    script = Path(__file__).with_name("browser_signature.ps1")
    output = _run(
        [
            str(powershell),
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(script),
            str(path),
        ]
    )
    try:
        evidence = json.loads(output)
    except json.JSONDecodeError:
        raise RuntimeError("browser-signature-mismatch") from None
    validate_signature_subject(browser, evidence.get("Status"), evidence.get("Subject"))
    return version, architecture


def _linux_installed(browser, path):
    path = Path(path).resolve(strict=True)
    owner_lines = _run(["/usr/bin/dpkg-query", "-S", str(path)]).splitlines()
    if len(owner_lines) != 1:
        raise RuntimeError("browser-identity-mismatch")
    package = owner_lines[0].rsplit(":", 1)[0].split(":", 1)[0]
    if package != PACKAGE_IDS[browser]:
        raise RuntimeError("browser-identity-mismatch")
    metadata = _run(
        [
            "/usr/bin/dpkg-query",
            "-W",
            "-f=${Package} ${Version} ${Architecture}",
            package,
        ]
    )
    fields = metadata.split()
    if len(fields) != 3:
        raise RuntimeError("browser-identity-mismatch")
    return validate_linux_package(browser, *fields)


def _macos_paths(path):
    executable = Path(path).resolve(strict=True)
    contents = executable.parent.parent
    if (
        executable.parent.name != "MacOS"
        or contents.name != "Contents"
        or contents.parent.suffix != ".app"
    ):
        raise RuntimeError("browser-identity-mismatch")
    return executable, contents, contents.parent


def _macos_installed(browser, path):
    executable, contents, app = _macos_paths(path)
    _run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(app)])
    signing_details = _run_with_stderr(["/usr/bin/codesign", "-dv", "--verbose=4", str(app)])
    validate_macos_signing(browser, signing_details)
    plist = contents / "Info.plist"
    if plist.stat().st_size > 1024 * 1024:
        raise RuntimeError("browser-identity-mismatch")
    with plist.open("rb") as stream:
        metadata = plistlib.load(stream)
    version = validate_bundle_metadata(
        browser,
        metadata.get("CFBundleIdentifier"),
        metadata.get("CFBundleShortVersionString"),
    )
    architectures = _run(["/usr/bin/lipo", "-info", str(executable)])
    has_x64 = "x86_64" in architectures
    has_arm64 = "arm64" in architectures
    if has_x64 and has_arm64:
        architecture = "universal"
    elif has_x64:
        architecture = "x64"
    elif has_arm64:
        architecture = "arm64"
    else:
        raise RuntimeError("binary-architecture-mismatch")
    return version, architecture


def installed_browser(browser, path, expected_architecture, platform_name=None):
    """Inspect and authenticate an installed browser before launching it."""
    if browser not in BROWSER_NAMES:
        raise RuntimeError("browser-identity-mismatch")
    platform_name = sys.platform if platform_name is None else platform_name
    adapters = {
        "win32": _windows_installed,
        "linux": _linux_installed,
        "darwin": _macos_installed,
    }
    if platform_name not in adapters:
        raise ValueError("unsupported-browser-platform")
    expected_architecture = normalise_architecture(expected_architecture)
    version, installed_architecture = adapters[platform_name](browser, Path(path))
    if installed_architecture != "universal" and installed_architecture != expected_architecture:
        raise RuntimeError("binary-architecture-mismatch")
    return version, installed_architecture


def _windows_process_architecture(pid):
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise RuntimeError("binary-architecture-mismatch")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    open_process = kernel32.OpenProcess
    open_process.restype = wintypes.HANDLE
    open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    is_wow64 = kernel32.IsWow64Process2
    is_wow64.restype = wintypes.BOOL
    is_wow64.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.WORD),
        ctypes.POINTER(wintypes.WORD),
    ]
    close_handle = kernel32.CloseHandle
    close_handle.restype = wintypes.BOOL
    close_handle.argtypes = [wintypes.HANDLE]
    handle = open_process(0x1000, False, pid)
    if not handle:
        raise RuntimeError("binary-architecture-mismatch")
    try:
        process_machine = wintypes.WORD()
        native_machine = wintypes.WORD()
        if not is_wow64(handle, ctypes.byref(process_machine), ctypes.byref(native_machine)):
            raise RuntimeError("binary-architecture-mismatch")
    finally:
        close_handle(handle)
    machine = native_machine.value if process_machine.value == 0 else process_machine.value
    if machine == 0x8664:
        return "x64"
    if machine == 0xAA64:
        return "arm64"
    raise RuntimeError("binary-architecture-mismatch")


def _linux_process_architecture(pid):
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise RuntimeError("binary-architecture-mismatch")
    executable = Path(f"/proc/{pid}/exe").resolve(strict=True)
    with executable.open("rb") as stream:
        return parse_elf_architecture(stream.read(64))


def _macos_process_architecture(pid):
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise RuntimeError("binary-architecture-mismatch")
    output = _run(["/bin/ps", "-o", "arch=", "-p", str(pid)])
    return normalise_architecture(output)


def running_process_architecture(pid, platform_name):
    adapters = {
        "win32": _windows_process_architecture,
        "linux": _linux_process_architecture,
        "darwin": _macos_process_architecture,
    }
    if platform_name not in adapters:
        raise ValueError("unsupported-browser-platform")
    return adapters[platform_name](pid)
