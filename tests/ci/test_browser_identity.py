import plistlib
import struct
from pathlib import Path

import browser_identity as identity
import pytest


def test_pe_architecture_accepts_only_expected_64_bit_machine_types():
    for machine, expected in ((0x8664, "x64"), (0xAA64, "arm64")):
        data = bytearray(256)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x80)
        data[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<H", data, 0x84, machine)
        assert identity.parse_pe_architecture(bytes(data)) == expected


def test_pe_architecture_rejects_malformed_or_emulated_32_bit_inputs():
    with pytest.raises(RuntimeError, match="binary-architecture-mismatch"):
        identity.parse_pe_architecture(b"not a PE")
    data = bytearray(256)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, 0x14C)
    with pytest.raises(RuntimeError, match="binary-architecture-mismatch"):
        identity.parse_pe_architecture(bytes(data))


@pytest.mark.parametrize("machine,expected", [(62, "x64"), (183, "arm64")])
def test_elf_architecture_reads_real_64_bit_headers(machine, expected):
    data = bytearray(64)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", data, 18, machine)
    assert identity.parse_elf_architecture(bytes(data)) == expected


def test_elf_architecture_rejects_wrapper_text_and_unknown_machines():
    with pytest.raises(RuntimeError, match="binary-architecture-mismatch"):
        identity.parse_elf_architecture(b"#!/bin/sh\n")
    data = bytearray(64)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", data, 18, 40)
    with pytest.raises(RuntimeError, match="binary-architecture-mismatch"):
        identity.parse_elf_architecture(bytes(data))


@pytest.mark.parametrize(
    "value,expected",
    [("x64", "x64"), ("AMD64", "x64"), ("x86_64", "x64"), ("aarch64", "arm64"), ("ARM64", "arm64")],
)
def test_architecture_normalisation_is_explicit(value, expected):
    assert identity.normalise_architecture(value) == expected


def test_architecture_normalisation_rejects_unknown_values():
    with pytest.raises(RuntimeError, match="binary-architecture-mismatch"):
        identity.normalise_architecture("x86")


@pytest.mark.parametrize(
    "browser,package,version,architecture,expected_version,expected_arch",
    [
        ("chrome", "google-chrome-stable", "159.0.8154.58-1", "amd64", "159.0.8154.58", "x64"),
        ("edge", "microsoft-edge-stable", "158.0.4370.61-1", "arm64", "158.0.4370.61", "arm64"),
        ("brave", "brave-browser", "1.101.63-1", "amd64", "1.101.63", "x64"),
    ],
)
def test_linux_package_identity_and_versions_are_checked(
    browser, package, version, architecture, expected_version, expected_arch
):
    assert identity.validate_linux_package(browser, package, version, architecture) == (
        expected_version,
        expected_arch,
    )


def test_linux_package_rejects_wrong_product_or_malformed_version():
    with pytest.raises(RuntimeError, match="browser-identity-mismatch"):
        identity.validate_linux_package("chrome", "chromium", "159.0.8154.58-1", "amd64")
    with pytest.raises(RuntimeError, match="browser-version-mismatch"):
        identity.validate_linux_package("chrome", "google-chrome-stable", "latest", "amd64")


@pytest.mark.parametrize(
    "browser,bundle,version",
    [
        ("chrome", "com.google.Chrome", "159.0.8154.58"),
        ("edge", "com.microsoft.edgemac", "158.0.4370.61"),
        ("brave", "com.brave.Browser", "1.101.63"),
    ],
)
def test_macos_bundle_identity_is_exact(browser, bundle, version):
    assert identity.validate_bundle_metadata(browser, bundle, version) == version


def test_macos_bundle_rejects_wrong_product():
    with pytest.raises(RuntimeError, match="browser-identity-mismatch"):
        identity.validate_bundle_metadata("chrome", "org.chromium.Chromium", "159.0.8154.58")


def test_macos_signing_requires_exact_bundle_team_and_developer_id_authority():
    for browser, bundle, team, publisher in (
        ("chrome", "com.google.Chrome", "EQHXZ8M8AV", "Google LLC"),
        ("edge", "com.microsoft.edgemac", "UBF8T346G9", "Microsoft Corporation"),
        ("brave", "com.brave.Browser", "KL8N8XSYF4", "Brave Software, Inc."),
    ):
        details = (
            f"Identifier={bundle}\n"
            f"TeamIdentifier={team}\n"
            f"Authority=Developer ID Application: {publisher} ({team})\n"
            "Authority=Developer ID Certification Authority\n"
        )
        assert identity.validate_macos_signing(browser, details) == team


@pytest.mark.parametrize(
    "details",
    [
        "Identifier=com.brave.Browser\nTeamIdentifier=KL8N8XSYF6\nAuthority=Developer ID Application: Brave Software, Inc.\n",
        "Identifier=com.brave.Browser\nTeamIdentifier=KL8N8XSYF4\nAuthority=Self Signed\n",
        "Identifier=org.chromium.Chromium\nTeamIdentifier=KL8N8XSYF4\nAuthority=Developer ID Application: Brave Software, Inc.\n",
        "Identifier=com.brave.Browser\nTeamIdentifier=not set\nAuthority=Developer ID Application: Brave Software, Inc.\n",
    ],
)
def test_macos_signing_rejects_wrong_team_bundle_or_non_developer_id(details):
    with pytest.raises(RuntimeError, match="browser-signature-mismatch"):
        identity.validate_macos_signing("brave", details)


@pytest.mark.parametrize(
    "browser,subject",
    [
        ("chrome", "CN=Google LLC, O=Google LLC"),
        ("edge", "CN=Microsoft Corporation, O=Microsoft Corporation"),
        ("brave", "CN=Brave Software, Inc., O=Brave Software, Inc."),
    ],
)
def test_windows_signature_status_and_publisher_are_checked(browser, subject):
    identity.validate_signature_subject(browser, "Valid", subject)


def test_windows_signature_rejects_invalid_or_wrong_publisher():
    with pytest.raises(RuntimeError, match="browser-signature-mismatch"):
        identity.validate_signature_subject("chrome", "NotSigned", "CN=Google LLC")
    with pytest.raises(RuntimeError, match="browser-signature-mismatch"):
        identity.validate_signature_subject("chrome", "Valid", "CN=Untrusted Publisher")


def test_running_evidence_requires_stable_version_and_native_process_architecture():
    evidence = identity.validate_running_evidence(
        "chrome",
        "159.0.8154.58",
        "159.0.8154.58",
        "x64",
        "x64",
    )
    assert evidence == {
        "browser": "chrome",
        "version": "159.0.8154.58",
        "architecture": "x64",
        "versionStable": True,
        "runningArchitectureVerified": True,
    }
    with pytest.raises(RuntimeError, match="browser-version-changed-during-test"):
        identity.validate_running_evidence("chrome", "1.2.3.4", "1.2.3.5", "x64", "x64")
    with pytest.raises(RuntimeError, match="binary-architecture-mismatch"):
        identity.validate_running_evidence("chrome", "1.2.3.4", "1.2.3.4", "x64", "arm64")


def test_installed_browser_dispatches_by_os_and_enforces_expected_architecture(monkeypatch):
    calls = []

    def windows(browser, _path):
        calls.append(("win32", browser))
        return "1.2.3.4", "x64"

    def linux(browser, _path):
        calls.append(("linux", browser))
        return "1.2.3.4", "x64"

    def macos(browser, _path):
        calls.append(("darwin", browser))
        return "1.2.3.4", "x64"

    monkeypatch.setattr(identity, "_windows_installed", windows)
    monkeypatch.setattr(identity, "_linux_installed", linux)
    monkeypatch.setattr(identity, "_macos_installed", macos)
    for platform in ("win32", "linux", "darwin"):
        assert identity.installed_browser("chrome", Path("unused"), "x64", platform) == (
            "1.2.3.4",
            "x64",
        )
    assert calls == [("win32", "chrome"), ("linux", "chrome"), ("darwin", "chrome")]
    with pytest.raises(RuntimeError, match="binary-architecture-mismatch"):
        identity.installed_browser("chrome", Path("unused"), "arm64", "linux")
    with pytest.raises(ValueError, match="unsupported-browser-platform"):
        identity.installed_browser("chrome", Path("unused"), "x64", "other")


def test_running_process_architecture_dispatches_by_os(monkeypatch):
    monkeypatch.setattr(identity, "_windows_process_architecture", lambda _pid: "x64")
    monkeypatch.setattr(identity, "_linux_process_architecture", lambda _pid: "arm64")
    monkeypatch.setattr(identity, "_macos_process_architecture", lambda _pid: "x64")
    assert identity.running_process_architecture(10, "win32") == "x64"
    assert identity.running_process_architecture(10, "linux") == "arm64"
    assert identity.running_process_architecture(10, "darwin") == "x64"
    with pytest.raises(ValueError, match="unsupported-browser-platform"):
        identity.running_process_architecture(10, "other")


def test_linux_installed_reads_package_ownership_and_version(tmp_path, monkeypatch):
    executable = tmp_path / "chrome"
    executable.write_bytes(b"wrapper")
    calls = []

    def fake_run(command):
        calls.append(command)
        if command[1] == "-S":
            return f"google-chrome-stable: {executable.resolve()}\n"
        assert command[1] == "-W"
        return "google-chrome-stable 159.0.8154.58-1 amd64\n"

    monkeypatch.setattr(identity, "_run", fake_run)

    assert identity._linux_installed("chrome", executable) == ("159.0.8154.58", "x64")
    assert len(calls) == 2


def test_linux_installed_rejects_wrong_package_owner(tmp_path, monkeypatch):
    executable = tmp_path / "chrome"
    executable.write_bytes(b"wrapper")
    monkeypatch.setattr(
        identity,
        "_run",
        lambda _command: f"chromium: {executable.resolve()}\n",
    )
    with pytest.raises(RuntimeError, match="browser-identity-mismatch"):
        identity._linux_installed("chrome", executable)


def test_macos_installed_verifies_signature_bundle_and_universal_binary(tmp_path, monkeypatch):
    contents = tmp_path / "Brave Browser.app" / "Contents"
    executable = contents / "MacOS" / "Brave Browser"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"binary")
    with (contents / "Info.plist").open("wb") as stream:
        plistlib.dump(
            {
                "CFBundleIdentifier": "com.brave.Browser",
                "CFBundleShortVersionString": "1.101.63",
            },
            stream,
        )
    calls = []

    def fake_run(command):
        calls.append(command)
        if command[0].endswith("codesign"):
            return ""
        assert command[0].endswith("lipo")
        return "Architectures in the fat file: Brave Browser are: x86_64 arm64"

    signing_calls = []

    def fake_signing_details(command):
        signing_calls.append(command)
        return (
            "Identifier=com.brave.Browser\n"
            "TeamIdentifier=KL8N8XSYF4\n"
            "Authority=Developer ID Application: Brave Software, Inc. (KL8N8XSYF4)\n"
        )

    monkeypatch.setattr(identity, "_run", fake_run)
    monkeypatch.setattr(identity, "_run_with_stderr", fake_signing_details)

    assert identity._macos_installed("brave", executable) == ("1.101.63", "universal")
    assert [Path(command[0]).name for command in calls] == ["codesign", "lipo"]
    assert signing_calls == [["/usr/bin/codesign", "-dv", "--verbose=4", str(contents.parent)]]


def test_macos_process_architecture_uses_running_process_not_bundle_capabilities(monkeypatch):
    monkeypatch.setattr(identity, "_run", lambda _command: "arm64\n")
    assert identity._macos_process_architecture(123) == "arm64"
