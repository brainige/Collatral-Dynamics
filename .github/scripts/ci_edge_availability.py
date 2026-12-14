"""Report Microsoft Edge's live Linux ARM64 package availability without a fake pass."""

import argparse
import hashlib
import json
import re
from pathlib import Path

from ci_download import open_download
from ci_policy import CiPolicyError

BASE_URL = "https://packages.microsoft.com/repos/edge-stable/dists/stable"
RELEASE_URL = BASE_URL + "/Release"
PACKAGES_URL = BASE_URL + "/main/binary-arm64/Packages"
MAX_METADATA_BYTES = 2 * 1024 * 1024


def evaluate_edge_release(release_text):
    """Require a fresh, exact empty ARM64 index; anything else needs review."""
    if not isinstance(release_text, str) or len(release_text) > MAX_METADATA_BYTES:
        raise CiPolicyError("edge-release-malformed")
    date_match = re.search(r"^Date: (.+)$", release_text, re.MULTILINE)
    match = re.search(
        r"^ ([0-9a-f]{64}) +([0-9]+) +main/binary-arm64/Packages$",
        release_text,
        re.MULTILINE,
    )
    if date_match is None or match is None:
        raise CiPolicyError("edge-release-malformed")
    size = int(match.group(2))
    if size != 0:
        raise CiPolicyError("edge-arm64-package-available")
    return {
        "lane": "linux-arm64",
        "browser": "edge",
        "status": "unavailable-upstream",
        "browserTestExecuted": False,
        "releaseDate": date_match.group(1),
        "packageIndexBytes": size,
        "packageIndexSha256": match.group(1),
    }


def verify_package_payload(payload, report):
    """Bind the downloaded index to the Release size and SHA-256."""
    if (
        len(payload) != report["packageIndexBytes"]
        or hashlib.sha256(payload).hexdigest() != report["packageIndexSha256"]
    ):
        raise CiPolicyError("edge-package-index-mismatch")


def _fetch(url):
    with open_download(url, timeout=20) as response:
        payload = response.read(MAX_METADATA_BYTES + 1)
    if len(payload) > MAX_METADATA_BYTES:
        raise CiPolicyError("edge-availability-fetch-failed")
    return payload


def live_report():
    release = _fetch(RELEASE_URL)
    try:
        release_text = release.decode("utf-8")
    except UnicodeDecodeError:
        raise CiPolicyError("edge-release-malformed") from None
    report = evaluate_edge_release(release_text)
    verify_package_payload(_fetch(PACKAGES_URL), report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = live_report()
        temporary = args.summary.with_name(args.summary.name + ".tmp")
        temporary.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        temporary.replace(args.summary)
    except (CiPolicyError, OSError) as error:
        code = str(error) if isinstance(error, CiPolicyError) else "edge-availability-fetch-failed"
        parser.exit(1, f"Edge availability check failed: {code}\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
