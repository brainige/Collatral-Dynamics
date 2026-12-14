"""Verify every pinned Brave install asset's signed checksum before browser jobs."""

import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path

from ci_download import open_download
from ci_policy import CiPolicyError

FINGERPRINT = "B840107020F8BED83CF7696DEDC0814C91A8144D"
KEY_URL = "https://brave-browser-downloads.s3.brave.com/keys/github-checksums-release.asc"
RELEASE_PREFIX = "https://github.com/brave/brave-browser/releases/download/v1.101.63/"
RELEASE_API_URL = "https://api.github.com/repos/brave/brave-browser/releases/tags/v1.101.63"
ASSETS = {
    "windows-x64": {
        "name": "BraveBrowserStandaloneSilentSetup.exe",
        "digest": "0772f2e73e41dfee649652a9303233667be59c5b77bb4b4ab248cc8fba2bb503",
    },
    "windows-arm64": {
        "name": "BraveBrowserStandaloneSilentSetupArm64.exe",
        "digest": "2f281c2f0a749a3f47e41088ea979290938bbcc9991953cfc2fc1f93a9a68c71",
    },
    "linux-x64": {
        "name": "brave-browser_1.101.63_amd64.deb",
        "digest": "8db33b1a10e22976d1f5fd5f10de43c9b9c8dc45a2de7fcd271e20e6de650396",
    },
    "linux-arm64": {
        "name": "brave-browser_1.101.63_arm64.deb",
        "digest": "a67e5e09f17dd40bc024f73d8e83f46acfcea788bf0a4a157af34023bcb007cc",
    },
    "macos-intel": {
        "name": "Brave-Browser-x64.dmg",
        "digest": "7c07daf97aea4e0a5afdaba77e98a32d9bdc7c3b18df50db40ea45f669e4cc09",
    },
    "macos-apple": {
        "name": "Brave-Browser-arm64.dmg",
        "digest": "c883f0bc39661af4e8827a171c568a5fcb23d5343bb968e041765253a9992791",
    },
}


def parse_checksum(text, expected_digest):
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        raise CiPolicyError("brave-checksum-mismatch")
    fields = lines[0].split()
    if len(fields) != 2 or fields[0].lower() != expected_digest:
        raise CiPolicyError("brave-checksum-mismatch")
    return fields[0].lower()


def parse_key_fingerprints(output):
    fingerprints = re.findall(r"^fpr:+([0-9A-F]{40}):", output, re.MULTILINE)
    if FINGERPRINT not in fingerprints:
        raise CiPolicyError("brave-key-fingerprint-mismatch")
    return FINGERPRINT


def parse_valid_signature(output):
    match = re.search(r"\[GNUPG:\] VALIDSIG ([0-9A-F]{40}) ", output)
    if match is None or "[GNUPG:] GOODSIG " not in output or match.group(1) != FINGERPRINT:
        raise CiPolicyError("brave-signature-verification-failed")
    return match.group(1)


def validate_release_metadata(text):
    """Bind the static registry to the current official GitHub release API response."""
    if not isinstance(text, str) or len(text) > 2 * 1024 * 1024:
        raise CiPolicyError("brave-release-metadata-mismatch")
    try:
        release = json.loads(text)
    except json.JSONDecodeError:
        raise CiPolicyError("brave-release-metadata-mismatch") from None
    if (
        not isinstance(release, dict)
        or release.get("tag_name") != "v1.101.63"
        or release.get("draft") is not False
        or release.get("prerelease") is not False
        or not isinstance(release.get("assets"), list)
    ):
        raise CiPolicyError("brave-release-metadata-mismatch")
    records = {}
    for record in release["assets"]:
        if not isinstance(record, dict) or not isinstance(record.get("name"), str):
            raise CiPolicyError("brave-release-metadata-mismatch")
        name = record["name"]
        if name in records:
            raise CiPolicyError("brave-release-metadata-mismatch")
        records[name] = record
    for asset in ASSETS.values():
        for suffix in ("", ".sha256", ".sha256.asc"):
            name = asset["name"] + suffix
            record = records.get(name)
            if record is None or record.get("browser_download_url") != RELEASE_PREFIX + name:
                raise CiPolicyError("brave-release-metadata-mismatch")
            if not suffix and record.get("digest") != f"sha256:{asset['digest']}":
                raise CiPolicyError("brave-release-metadata-mismatch")
    return True


def _download(url, destination, max_bytes=16384):
    destination = Path(destination)
    with open_download(url, timeout=30) as response:
        payload = response.read(max_bytes + 1)
    if len(payload) > max_bytes:
        raise CiPolicyError("brave-download-failed")
    temporary = destination.with_name(destination.name + ".tmp")
    temporary.write_bytes(payload)
    temporary.replace(destination)


def _gpg(gpg, home, *arguments):
    completed = subprocess.run(  # noqa: S603 - fixed GPG executable and verification arguments
        [str(gpg), "--batch", "--homedir", str(home), *arguments],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    if completed.returncode != 0:
        raise CiPolicyError("brave-signature-verification-failed")
    return completed.stdout


def verify_all(output_dir, gpg, *, downloader=None):
    """Freshly verify the key and all six signed checksum assets."""
    downloader = _download if downloader is None else downloader
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    release_path = output_dir / "release.json"
    downloader(RELEASE_API_URL, release_path, max_bytes=2 * 1024 * 1024)
    validate_release_metadata(release_path.read_text(encoding="utf-8"))
    home = output_dir / "gnupg"
    home.mkdir(mode=0o700, exist_ok=True)
    key_path = output_dir / "brave-key.asc"
    downloader(KEY_URL, key_path)
    parse_key_fingerprints(_gpg(gpg, home, "--with-colons", "--show-keys", str(key_path)))
    _gpg(gpg, home, "--import", str(key_path))
    verified = []
    for lane, asset in ASSETS.items():
        checksum_path = output_dir / (asset["name"] + ".sha256")
        signature_path = output_dir / (asset["name"] + ".sha256.asc")
        downloader(RELEASE_PREFIX + asset["name"] + ".sha256", checksum_path)
        downloader(RELEASE_PREFIX + asset["name"] + ".sha256.asc", signature_path)
        parse_checksum(checksum_path.read_text(encoding="utf-8"), asset["digest"])
        output = _gpg(
            gpg, home, "--status-fd=1", "--verify", str(signature_path), str(checksum_path)
        )
        fingerprint = parse_valid_signature(output)
        verified.append(
            {
                "lane": lane,
                "asset": asset["name"],
                "digest": asset["digest"],
                "signatureFingerprint": fingerprint,
            }
        )
    return {
        "status": "verified",
        "releaseApiVerified": True,
        "assetCount": len(verified),
        "assets": verified,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--gpg", type=Path)
    args = parser.parse_args()
    gpg = args.gpg or shutil.which("gpg")
    if not gpg:
        parser.exit(1, "Brave checksum verification failed: gpg-not-found\n")
    try:
        summary = verify_all(args.output_dir, gpg)
        summary_path = args.output_dir / "brave-checksums.json"
        temporary = summary_path.with_name(summary_path.name + ".tmp")
        temporary.write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        temporary.replace(summary_path)
    except (CiPolicyError, OSError) as error:
        code = str(error) if isinstance(error, CiPolicyError) else "brave-checksum-io-error"
        parser.exit(1, f"Brave checksum verification failed: {code}\n")
    print(json.dumps({"status": summary["status"], "assetCount": summary["assetCount"]}))


if __name__ == "__main__":
    main()
