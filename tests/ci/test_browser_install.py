import hashlib
from pathlib import Path

import pytest
from ci_brave_checksums import ASSETS
from ci_browser_install import (
    ensure_browser,
    parse_deb_metadata,
    sha256_file,
    write_executable_environment,
)
from ci_policy import CiPolicyError


def test_valid_preinstalled_chrome_and_edge_do_not_install():
    for browser, version in (("chrome", "159.0.8154.58"), ("edge", "159.0.4402.55")):
        summary = ensure_browser(
            browser,
            "linux-x64",
            "/unused",
            platform_name="linux",
            discoverer=lambda *_: Path("/browser"),
            inspector=lambda *_, version=version: (version, "x64"),
            install_brave_fn=lambda *_: (_ for _ in ()).throw(AssertionError("no install")),
        )
        assert summary["status"] == "preinstalled"
        assert summary["version"] == version


def test_preinstalled_brave_accepts_exact_release_or_windows_file_alias():
    for version in ("1.101.63", "159.1.101.63"):
        summary = ensure_browser(
            "brave",
            "windows-x64",
            "/unused",
            platform_name="win32",
            discoverer=lambda *_: Path("/browser"),
            inspector=lambda *_, version=version: (version, "x64"),
            install_brave_fn=lambda *_: (_ for _ in ()).throw(AssertionError("no install")),
        )
        assert summary["status"] == "preinstalled"


def test_missing_brave_uses_exact_pinned_lane_asset(tmp_path):
    seen = []
    executable = tmp_path / "brave"

    def install(_lane, _output):
        seen.append(True)
        return executable

    summary = ensure_browser(
        "brave",
        "linux-arm64",
        tmp_path,
        platform_name="linux",
        discoverer=lambda *_: (_ for _ in ()).throw(CiPolicyError("browser-not-found")),
        inspector=lambda *_: ("1.101.63", "arm64"),
        install_brave_fn=install,
    )
    assert seen == [True]
    assert summary["status"] == "installed"
    assert summary["asset"] == ASSETS["linux-arm64"]["name"]


def test_missing_edge_does_not_substitute_or_install_another_product():
    with pytest.raises(CiPolicyError, match="browser-not-found"):
        ensure_browser(
            "edge",
            "linux-x64",
            "/unused",
            platform_name="linux",
            discoverer=lambda *_: (_ for _ in ()).throw(CiPolicyError("browser-not-found")),
        )


def test_missing_chrome_on_linux_arm64_uses_signed_google_repository(tmp_path):
    called = []
    summary = ensure_browser(
        "chrome",
        "linux-arm64",
        tmp_path,
        platform_name="linux",
        discoverer=lambda *_: (_ for _ in ()).throw(CiPolicyError("browser-not-found")),
        inspector=lambda *_: ("159.0.8154.58", "arm64"),
        install_chrome_arm64_fn=lambda _output: called.append(True) or Path("/chrome"),
    )
    assert called == [True]
    assert summary["status"] == "installed"


def test_asset_hash_is_streamed_and_exact(tmp_path):
    payload = b"small verified asset"
    asset = tmp_path / "asset.bin"
    asset.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()
    assert sha256_file(asset, expected) == expected
    with pytest.raises(CiPolicyError, match="asset-sha256-mismatch"):
        sha256_file(asset, "0" * 64)


def test_deb_metadata_checks_product_version_and_architecture():
    metadata = "Package: brave-browser\nVersion: 1.101.63\nArchitecture: arm64\n"
    assert parse_deb_metadata(metadata, "arm64") == ("1.101.63", "arm64")
    with pytest.raises(CiPolicyError, match="browser-identity-mismatch"):
        parse_deb_metadata("Package: chromium\nVersion: 1.101.63\nArchitecture: arm64", "arm64")


def test_github_environment_contains_only_the_executable_path(tmp_path):
    destination = tmp_path / "nested" / "github-env"
    write_executable_environment(Path("browser"), destination)
    assert destination.read_text(encoding="utf-8").splitlines() == ["BROWSER_EXECUTABLE=browser"]
