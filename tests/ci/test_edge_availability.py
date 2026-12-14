import hashlib

import pytest
from ci_edge_availability import (
    evaluate_edge_release,
    verify_package_payload,
)
from ci_policy import CiPolicyError

EMPTY_HASH = hashlib.sha256(b"").hexdigest()
RELEASE = f"""Origin: edge stable
Date: Fri, 11 Dec 2026 22:05:05 +0000
Architectures: amd64 arm64 armhf all
SHA256:
 abcd 1227202 main/binary-amd64/Packages
 {EMPTY_HASH} 0 main/binary-arm64/Packages
"""


def test_empty_arm64_index_is_an_explicit_unavailable_report_not_a_pass():
    report = evaluate_edge_release(RELEASE)
    assert report == {
        "lane": "linux-arm64",
        "browser": "edge",
        "status": "unavailable-upstream",
        "browserTestExecuted": False,
        "releaseDate": "Fri, 11 Dec 2026 22:05:05 +0000",
        "packageIndexBytes": 0,
        "packageIndexSha256": EMPTY_HASH,
    }
    verify_package_payload(b"", report)


def test_non_empty_arm64_index_forces_matrix_review():
    release = RELEASE.replace(
        f"{EMPTY_HASH} 0 main/binary-arm64/Packages",
        f"{'a' * 64} 123 main/binary-arm64/Packages",
    )
    with pytest.raises(CiPolicyError, match="edge-arm64-package-available"):
        evaluate_edge_release(release)


def test_missing_or_malformed_release_metadata_is_unknown_not_unavailable():
    with pytest.raises(CiPolicyError, match="edge-release-malformed"):
        evaluate_edge_release("not a release")
    with pytest.raises(CiPolicyError, match="edge-release-malformed"):
        evaluate_edge_release(RELEASE.replace("Date:", "Date"))


def test_package_payload_must_match_the_signed_release_metadata():
    report = evaluate_edge_release(RELEASE)
    with pytest.raises(CiPolicyError, match="edge-package-index-mismatch"):
        verify_package_payload(b"unexpected package", report)
