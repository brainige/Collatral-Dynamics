"""Validate lane-sealed JUnit evidence without treating skips as passes."""

import argparse
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from ci_policy import (
    CORE_BY_ID,
    EXPECTED_SUITE_COUNTS,
    NOT_APPLICABLE_NON_WINDOWS,
    CiPolicyError,
    non_windows_not_applicable,
)

MAX_REPORT_BYTES = 16 * 1024 * 1024


def _node_id(testcase):
    classname = testcase.get("classname")
    name = testcase.get("name")
    if not isinstance(classname, str) or not isinstance(name, str) or not name:
        raise CiPolicyError("malformed-node")
    parts = classname.split(".")
    if len(parts) < 3 or parts[0] != "tests" or not parts[-1].startswith("test_"):
        raise CiPolicyError("malformed-node")
    return "/".join(parts) + ".py::" + name


def _lane_attribute(root):
    if root.tag == "testsuite":
        return root.get("data-ci-lane"), [root]
    if root.tag != "testsuites":
        raise CiPolicyError("malformed-report")
    return root.get("data-ci-lane"), root.findall("testsuite")


def _parse(data):
    if not isinstance(data, bytes) or not data or len(data) > MAX_REPORT_BYTES:
        raise CiPolicyError("malformed-report")
    # Keep stdlib XML parsing safe without a new dependency: DTD/entity expansion is
    # never valid in this small JUnit contract and is rejected before the parser runs.
    upper_data = data.upper()
    if b"<!DOCTYPE" in upper_data or b"<!ENTITY" in upper_data:
        raise CiPolicyError("xml-declaration-not-allowed")
    try:
        return ET.fromstring(data)  # noqa: S314 - bounded, DTD/entity-free local JUnit
    except ET.ParseError:
        raise CiPolicyError("malformed-report") from None


def seal_junit(data, lane_id):
    """Add an immutable lane marker to a raw pytest report."""
    if lane_id not in CORE_BY_ID:
        raise CiPolicyError("unknown-lane")
    root = _parse(data)
    existing, _ = _lane_attribute(root)
    if existing is not None and existing != lane_id:
        raise CiPolicyError("lane-mismatch")
    root.set("data-ci-lane", lane_id)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def validate_junit(data, lane_id, *, expected_counts=None, expected_not_applicable=None):
    """Validate exact collection, lane, result, and not-applicable evidence."""
    if lane_id not in CORE_BY_ID:
        raise CiPolicyError("unknown-lane")
    root = _parse(data)
    report_lane, suites = _lane_attribute(root)
    if report_lane != lane_id:
        raise CiPolicyError("lane-mismatch")
    if not suites:
        raise CiPolicyError("zero-collection")

    use_global_registry = expected_counts is None
    counts = EXPECTED_SUITE_COUNTS if use_global_registry else expected_counts
    if expected_not_applicable is None:
        if use_global_registry and CORE_BY_ID[lane_id].os_family != "windows":
            expected_na = NOT_APPLICABLE_NON_WINDOWS
        else:
            expected_na = frozenset()
    else:
        expected_na = frozenset(expected_not_applicable)

    testcases = [testcase for suite in suites for testcase in suite.findall("testcase")]
    if not testcases:
        raise CiPolicyError("zero-collection")
    nodes = [_node_id(testcase) for testcase in testcases]
    if len(nodes) != len(set(nodes)):
        raise CiPolicyError("duplicate-test")
    if (
        use_global_registry
        and expected_not_applicable is None
        and CORE_BY_ID[lane_id].os_family != "windows"
    ):
        expected_na = non_windows_not_applicable(nodes)

    suite_counts = {}
    skipped = set()
    for testcase, node in zip(testcases, nodes, strict=True):
        suite = node.split("/")[1]
        if suite not in counts:
            raise CiPolicyError("unexpected-suite")
        suite_counts[suite] = suite_counts.get(suite, 0) + 1
        if testcase.find("failure") is not None:
            failure = testcase.find("failure")
            if "XPASS" in (failure.text or "") or "XPASS" in failure.get("message", ""):
                raise CiPolicyError("unexpected-xpass")
            raise CiPolicyError("test-failure")
        if testcase.find("error") is not None:
            raise CiPolicyError("test-error")
        skip = testcase.find("skipped")
        if skip is not None:
            if skip.get("type") == "pytest.xfail":
                raise CiPolicyError("unexpected-xfail")
            if node not in expected_na:
                raise CiPolicyError("unexpected-skip")
            skipped.add(node)

    if len(testcases) != sum(counts.values()) or suite_counts != counts:
        raise CiPolicyError("collection-count")
    if skipped != expected_na:
        missing = sorted(expected_na - skipped)
        raise CiPolicyError(f"not-applicable-mismatch:{missing}")
    return {
        "lane": lane_id,
        "collected": len(testcases),
        "executedPassCount": len(testcases) - len(skipped),
        "notApplicableCount": len(skipped),
        "suiteCounts": suite_counts,
        "status": "passed",
    }


def validate_file(xml_path, summary_path, lane_id, **validation_options):
    """Seal raw XML in external storage and publish only a small JSON summary."""
    xml_path = Path(xml_path)
    summary_path = Path(summary_path)
    if xml_path.resolve() == summary_path.resolve():
        raise CiPolicyError("summary-path-collision")
    sealed = seal_junit(xml_path.read_bytes(), lane_id)
    xml_path.write_bytes(sealed)
    summary = validate_junit(sealed, lane_id, **validation_options)
    temporary = summary_path.with_name(summary_path.name + ".tmp")
    temporary.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(summary_path)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xml", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--lane", required=True)
    args = parser.parse_args()
    try:
        summary = validate_file(args.xml, args.summary, args.lane)
    except (CiPolicyError, OSError) as error:
        code = str(error) if isinstance(error, CiPolicyError) else "report-io-error"
        parser.exit(1, f"CI JUnit validation failed: {code}\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
