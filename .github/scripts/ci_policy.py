"""Static CI registries and fail-closed policy helpers."""

import re
from dataclasses import dataclass


class CiPolicyError(ValueError):
    """A safe, expected CI policy rejection."""


@dataclass(frozen=True)
class CoreLane:
    id: str
    runner: str
    os_family: str
    arch: str


@dataclass(frozen=True)
class BrowserLane:
    id: str
    core_id: str
    browser: str


CORE_LANES = (
    CoreLane("windows-x64", "windows-2025", "windows", "x64"),
    CoreLane("windows-arm64", "windows-11-arm", "windows", "arm64"),
    CoreLane("linux-x64", "ubuntu-24.04", "linux", "x64"),
    CoreLane("linux-arm64", "ubuntu-24.04-arm", "linux", "arm64"),
    CoreLane("macos-intel", "macos-26-intel", "macos", "x64"),
    CoreLane("macos-apple", "macos-26", "macos", "arm64"),
)
CORE_BY_ID = {lane.id: lane for lane in CORE_LANES}

BROWSER_LANES = tuple(
    BrowserLane(f"{core.id}-{browser}", core.id, browser)
    for core in CORE_LANES
    for browser in (
        ("chrome", "brave") if core.id == "linux-arm64" else ("chrome", "edge", "brave")
    )
)

REQUIRED_NEEDS = (
    "detect-affected-areas",
    "quality",
    "core-tests",
    "security",
    "bug-checks",
    "brave-checksum-verification",
    "browser-compatibility",
    "edge-linux-arm64-availability",
)

EXPECTED_SUITE_COUNTS = {"ci": 174, "contracts": 301, "platform-security": 642}


def _node(test_file, test_name):
    return f"tests/platform-security/{test_file}.py::{test_name}"


NOT_APPLICABLE_NON_WINDOWS = frozenset(
    {
        _node(
            "test_helper_publication",
            "test_os_probe_uses_sibling_script_without_overriding_execution_policy",
        ),
    }
)

# These modules test a deliberately Windows-only production boundary. Every
# collected case in them must be marked not-applicable on other systems, so
# fixture setup cannot error before an in-body skip is reached. The validator
# still compares the exact JUnit node IDs and rejects any missing or extra skip.
NOT_APPLICABLE_MODULES_NON_WINDOWS = frozenset(
    {
        "tests/platform-security/test_paths.py",
        "tests/platform-security/test_windows_acl.py",
    }
)


def non_windows_not_applicable(nodes):
    expected = set(NOT_APPLICABLE_NON_WINDOWS)
    for node in nodes:
        if any(node.startswith(module + "::") for module in NOT_APPLICABLE_MODULES_NON_WINDOWS):
            expected.add(node)
    return frozenset(expected)


def evaluate_gate(needs):
    """Require the exact dependency set and a successful result for every job."""
    if not isinstance(needs, dict) or not needs:
        raise CiPolicyError("malformed-needs")
    expected = set(REQUIRED_NEEDS)
    actual = set(needs)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise CiPolicyError(f"needs-mismatch:missing={missing}:extra={extra}")
    for job in REQUIRED_NEEDS:
        evidence = needs[job]
        if not isinstance(evidence, dict) or not isinstance(evidence.get("result"), str):
            raise CiPolicyError(f"malformed-result:{job}")
        if evidence["result"] != "success":
            raise CiPolicyError(f"required-job-not-success:{job}:{evidence['result']}")
    return {
        "status": "success",
        "checkedJobCount": len(REQUIRED_NEEDS),
        "browserPassCount": len(BROWSER_LANES),
    }


def concurrency_group(event, sha, pull_request_number):
    """Keep every Main push independent while cancelling superseded PR runs."""
    if not isinstance(sha, str) or re.fullmatch(r"[0-9a-f]{40}", sha) is None:
        raise CiPolicyError("invalid-head-sha")
    if event == "push":
        return f"ci-main-{sha}", False
    if event == "pull_request":
        if isinstance(pull_request_number, bool) or not isinstance(pull_request_number, int):
            raise CiPolicyError("invalid-pull-request-number")
        if pull_request_number <= 0:
            raise CiPolicyError("invalid-pull-request-number")
        return f"ci-pr-{pull_request_number}", True
    raise CiPolicyError("unsupported-event")


def parse_nul_paths(payload):
    """Parse git's NUL-delimited output without losing unusual filenames."""
    if not isinstance(payload, bytes):
        raise CiPolicyError("malformed-path-output")
    if not payload:
        return ()
    if not payload.endswith(b"\0"):
        raise CiPolicyError("unterminated-path-output")
    paths = []
    for raw in payload[:-1].split(b"\0"):
        if not raw:
            raise CiPolicyError("empty-path-entry")
        try:
            path = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise CiPolicyError("undecodable-path-entry") from None
        paths.append(path)
    return tuple(paths)


def classify_paths(paths):
    """Report areas only; this output never controls required job execution."""
    areas = set()
    unknown = 0
    fallback = False
    for path in paths:
        if not isinstance(path, str) or not path or "\0" in path:
            raise CiPolicyError("invalid-path-entry")
        if path.startswith("contracts/") or path.startswith("tests/contracts/"):
            areas.add("contracts")
        elif path.startswith("backend/security/") or path.startswith("tests/platform-security/"):
            areas.add("platform-security")
        elif path.startswith("docs/") or path.endswith(".md"):
            areas.add("documentation")
        else:
            unknown += 1
            if (
                path.startswith(".github/")
                or path.startswith("tests/ci/")
                or path in {".python-version", "pyproject.toml", "uv.lock"}
            ):
                areas.add("ci-and-dependencies")
            fallback = True
    reasons = ["all-required-checks-run-on-every-change"]
    if fallback:
        reasons.append("full-fallback")
    return {
        "status": "reported",
        "fullSuite": True,
        "controlsExecution": False,
        "areas": sorted(areas),
        "unknownPathCount": unknown,
        "fullReasons": reasons,
    }
