import json

import pytest
from ci_junit import seal_junit, validate_file, validate_junit
from ci_policy import CiPolicyError

LANE = "linux-x64"
WINDOWS_LANE = "windows-x64"
NA_TEST = (
    "tests/platform-security/test_paths.py::"
    "test_real_windows_volume_probe_confirms_a_fixed_local_root"
)


def xml_for(*cases, lane=LANE, tests=None):
    rendered = []
    for classname, name, child in cases:
        rendered.append(f'<testcase classname="{classname}" name="{name}">{child}</testcase>')
    count = len(cases) if tests is None else tests
    return (
        f'<?xml version="1.0"?><testsuites data-ci-lane="{lane}"><testsuite tests="{count}" '
        f'errors="0" failures="0" skipped="0">{"".join(rendered)}</testsuite></testsuites>'
    ).encode()


def test_junit_accepts_an_exact_executed_suite():
    data = xml_for(("tests.contracts.test_example", "test_ok", ""))
    report = validate_junit(data, LANE, expected_counts={"contracts": 1})
    assert report == {
        "lane": LANE,
        "collected": 1,
        "executedPassCount": 1,
        "notApplicableCount": 0,
        "suiteCounts": {"contracts": 1},
        "status": "passed",
    }


def test_junit_allows_only_registered_non_windows_not_applicable_cases():
    data = xml_for(
        (
            "tests.platform-security.test_paths",
            "test_real_windows_volume_probe_confirms_a_fixed_local_root",
            '<skipped type="pytest.skip" message="Windows only" />',
        )
    )
    report = validate_junit(
        data,
        LANE,
        expected_counts={"platform-security": 1},
        expected_not_applicable={NA_TEST},
    )
    assert report["executedPassCount"] == 0
    assert report["notApplicableCount"] == 1


def test_junit_non_windows_module_registry_requires_every_exact_skip(monkeypatch):
    monkeypatch.setattr("ci_junit.EXPECTED_SUITE_COUNTS", {"platform-security": 3})
    cases = (
        ("tests.platform-security.test_paths", "test_windows_only", "<skipped />"),
        ("tests.platform-security.test_server", "test_cross_platform", ""),
        (
            "tests.platform-security.test_helper_publication",
            "test_os_probe_uses_sibling_script_without_overriding_execution_policy",
            "<skipped />",
        ),
    )
    report = validate_junit(xml_for(*cases), LANE)
    assert report["notApplicableCount"] == 2
    assert report["executedPassCount"] == 1

    missing_skip = (
        ("tests.platform-security.test_paths", "test_windows_only", ""),
        ("tests.platform-security.test_server", "test_cross_platform", ""),
        (
            "tests.platform-security.test_helper_publication",
            "test_os_probe_uses_sibling_script_without_overriding_execution_policy",
            "<skipped />",
        ),
    )
    with pytest.raises(CiPolicyError, match="not-applicable-mismatch"):
        validate_junit(xml_for(*missing_skip), LANE)


def test_junit_rejects_the_same_skip_on_windows():
    data = xml_for(
        (
            "tests.platform-security.test_paths",
            "test_real_windows_volume_probe_confirms_a_fixed_local_root",
            '<skipped type="pytest.skip" message="privilege missing" />',
        ),
        lane=WINDOWS_LANE,
    )
    with pytest.raises(CiPolicyError, match="unexpected-skip"):
        validate_junit(
            data,
            WINDOWS_LANE,
            expected_counts={"platform-security": 1},
            expected_not_applicable=set(),
        )


def test_junit_rejects_an_unregistered_skip():
    data = xml_for(("tests.contracts.test_example", "test_ok", "<skipped />"))
    with pytest.raises(CiPolicyError, match="unexpected-skip"):
        validate_junit(data, LANE, expected_counts={"contracts": 1})


def test_junit_rejects_zero_collection():
    with pytest.raises(CiPolicyError, match="zero-collection"):
        validate_junit(xml_for(tests=0), LANE, expected_counts={"contracts": 1})


def test_junit_rejects_missing_expected_tests():
    data = xml_for(("tests.contracts.test_example", "test_ok", ""))
    with pytest.raises(CiPolicyError, match="collection-count"):
        validate_junit(data, LANE, expected_counts={"contracts": 2})


def test_junit_rejects_an_unexpected_suite():
    data = xml_for(("tests.unknown.test_example", "test_ok", ""))
    with pytest.raises(CiPolicyError, match="unexpected-suite"):
        validate_junit(data, LANE, expected_counts={"contracts": 1})


def test_junit_rejects_a_lane_mismatch():
    data = xml_for(("tests.contracts.test_example", "test_ok", ""), lane="macos-apple")
    with pytest.raises(CiPolicyError, match="lane-mismatch"):
        validate_junit(data, LANE, expected_counts={"contracts": 1})


@pytest.mark.parametrize(
    "child",
    [
        '<skipped type="pytest.xfail" message="expected failure" />',
        '<failure message="[XPASS(strict)]">XPASS</failure>',
        '<failure message="assertion">failure</failure>',
        '<error message="collection">error</error>',
    ],
)
def test_junit_rejects_xfail_xpass_failures_and_errors(child):
    data = xml_for(("tests.contracts.test_example", "test_ok", child))
    with pytest.raises(CiPolicyError):
        validate_junit(data, LANE, expected_counts={"contracts": 1})


def test_junit_rejects_duplicate_node_ids():
    data = xml_for(
        ("tests.contracts.test_example", "test_ok", ""),
        ("tests.contracts.test_example", "test_ok", ""),
    )
    with pytest.raises(CiPolicyError, match="duplicate-test"):
        validate_junit(data, LANE, expected_counts={"contracts": 2})


def test_junit_rejects_malformed_xml_and_malformed_node_ids():
    with pytest.raises(CiPolicyError, match="malformed-report"):
        validate_junit(b"not xml", LANE, expected_counts={"contracts": 1})
    data = xml_for(("invalid", "test_ok", ""))
    with pytest.raises(CiPolicyError, match="malformed-node"):
        validate_junit(data, LANE, expected_counts={"contracts": 1})


def test_junit_rejects_entity_declarations_before_parsing():
    data = b"""<?xml version="1.0"?>
<!DOCTYPE testsuites [<!ENTITY suite_name "tests.contracts.test_example">]>
<testsuites data-ci-lane="linux-x64"><testsuite tests="1">
<testcase classname="&suite_name;" name="test_ok" />
</testsuite></testsuites>"""
    with pytest.raises(CiPolicyError, match="xml-declaration-not-allowed"):
        validate_junit(data, LANE, expected_counts={"contracts": 1})


def test_seal_junit_adds_the_lane_once_and_never_overwrites_it():
    data = xml_for(("tests.contracts.test_example", "test_ok", ""))
    unsealed = data.replace(b' data-ci-lane="linux-x64"', b"")

    sealed = seal_junit(unsealed, LANE)

    assert validate_junit(sealed, LANE, expected_counts={"contracts": 1})["lane"] == LANE
    assert seal_junit(sealed, LANE) == sealed
    with pytest.raises(CiPolicyError, match="lane-mismatch"):
        seal_junit(sealed, WINDOWS_LANE)


def test_validate_file_seals_raw_pytest_xml_and_writes_sanitised_summary(tmp_path):
    xml_path = tmp_path / "raw.xml"
    summary_path = tmp_path / "summary.json"
    raw = xml_for(("tests.contracts.test_example", "test_ok", ""))
    xml_path.write_bytes(raw.replace(b' data-ci-lane="linux-x64"', b""))

    report = validate_file(
        xml_path,
        summary_path,
        LANE,
        expected_counts={"contracts": 1},
    )

    assert report["executedPassCount"] == 1
    assert json.loads(summary_path.read_text(encoding="utf-8")) == report
    assert validate_junit(xml_path.read_bytes(), LANE, expected_counts={"contracts": 1})
    with pytest.raises(CiPolicyError, match="summary-path"):
        validate_file(xml_path, xml_path, LANE, expected_counts={"contracts": 1})
