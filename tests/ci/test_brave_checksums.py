import json

import pytest
from ci_brave_checksums import (
    ASSETS,
    FINGERPRINT,
    RELEASE_API_URL,
    RELEASE_PREFIX,
    parse_checksum,
    parse_key_fingerprints,
    parse_valid_signature,
    validate_release_metadata,
    verify_all,
)
from ci_policy import CiPolicyError

DIGEST = "0772f2e73e41dfee649652a9303233667be59c5b77bb4b4ab248cc8fba2bb503"


def release_metadata():
    assets = []
    for asset in ASSETS.values():
        for suffix in ("", ".sha256", ".sha256.asc"):
            name = asset["name"] + suffix
            assets.append(
                {
                    "name": name,
                    "digest": f"sha256:{asset['digest']}" if not suffix else None,
                    "browser_download_url": RELEASE_PREFIX + name,
                }
            )
    return {
        "tag_name": "v1.101.63",
        "draft": False,
        "prerelease": False,
        "assets": assets,
    }


def test_install_asset_registry_has_exact_six_verified_lanes():
    assert set(ASSETS) == {
        "windows-x64",
        "windows-arm64",
        "linux-x64",
        "linux-arm64",
        "macos-intel",
        "macos-apple",
    }
    assert len({asset["name"] for asset in ASSETS.values()}) == 6
    assert len({asset["digest"] for asset in ASSETS.values()}) == 6
    for asset in ASSETS.values():
        assert len(asset["digest"]) == 64
        int(asset["digest"], 16)


def test_checksum_parser_binds_official_digest_not_sidecar_filename():
    assert (
        parse_checksum(f"{DIGEST}  BraveBrowserStandaloneSilentSetup_159.exe\n", DIGEST) == DIGEST
    )
    with pytest.raises(CiPolicyError, match="brave-checksum-mismatch"):
        parse_checksum(f"{'0' * 64}  file.exe\n", DIGEST)
    with pytest.raises(CiPolicyError, match="brave-checksum-mismatch"):
        parse_checksum(f"{DIGEST} first.exe\n{DIGEST} second.exe\n", DIGEST)


def test_signature_parser_requires_exact_good_signature_fingerprint():
    output = (
        "[GNUPG:] GOODSIG EDC0814C91A8144D Brave Checksums Release\n"
        f"[GNUPG:] VALIDSIG {FINGERPRINT} 2026-12-09 1796838381 0 4 0 1 10 00 {FINGERPRINT}\n"
    )
    assert parse_valid_signature(output) == FINGERPRINT
    with pytest.raises(CiPolicyError, match="brave-signature-verification-failed"):
        parse_valid_signature("[GNUPG:] BADSIG EDC0814C91A8144D\n")


def test_key_bundle_must_contain_the_pinned_primary_fingerprint():
    assert parse_key_fingerprints(f"fpr:::::::::{FINGERPRINT}:\n") == FINGERPRINT
    with pytest.raises(CiPolicyError, match="brave-key-fingerprint-mismatch"):
        parse_key_fingerprints("fpr:::::::::0000000000000000000000000000000000000000:\n")


def test_live_release_metadata_must_match_all_assets_digests_urls_and_sidecars():
    assert validate_release_metadata(json.dumps(release_metadata())) is True


@pytest.mark.parametrize(
    "mutation", ["draft", "digest", "sha256-sidecar", "asc-sidecar", "url", "duplicate"]
)
def test_live_release_metadata_rejects_missing_or_wrong_evidence(mutation):
    payload = release_metadata()
    if mutation == "draft":
        payload["draft"] = True
    elif mutation == "digest":
        payload["assets"][0]["digest"] = "sha256:" + "0" * 64
    elif mutation == "sha256-sidecar":
        payload["assets"].pop(1)
    elif mutation == "asc-sidecar":
        payload["assets"].pop(2)
    elif mutation == "url":
        payload["assets"][0]["browser_download_url"] = "https://evil.example/asset"
    else:
        payload["assets"].append(payload["assets"][0])
    with pytest.raises(CiPolicyError, match="brave-release-metadata-mismatch"):
        validate_release_metadata(json.dumps(payload))


def test_verify_all_checks_every_asset_with_one_key_import(tmp_path, monkeypatch):
    imports = []

    def fake_gpg(_gpg, _home, *arguments):
        if "--show-keys" in arguments:
            return f"fpr:::::::::{FINGERPRINT}:\n"
        if "--import" in arguments:
            imports.append(arguments[-1])
            return ""
        assert "--verify" in arguments
        return f"[GNUPG:] GOODSIG signature\n[GNUPG:] VALIDSIG {FINGERPRINT} \n"

    def downloader(url, destination, max_bytes=16384):
        if url == RELEASE_API_URL:
            destination.write_text(json.dumps(release_metadata()), encoding="utf-8")
            return
        if url.endswith("github-checksums-release.asc"):
            destination.write_text("key", encoding="utf-8")
            return
        asset_name = url.rsplit("/", 1)[-1].removesuffix(".asc").removesuffix(".sha256")
        asset = next(asset for asset in ASSETS.values() if asset["name"] == asset_name)
        if url.endswith(".asc"):
            destination.write_text("signature", encoding="utf-8")
        else:
            destination.write_text(f"{asset['digest']}  installer\n", encoding="utf-8")

    monkeypatch.setattr("ci_brave_checksums._gpg", fake_gpg)
    summary = verify_all(tmp_path, "gpg", downloader=downloader)
    assert summary["status"] == "verified"
    assert summary["releaseApiVerified"] is True
    assert summary["assetCount"] == 6
    assert len(imports) == 1
