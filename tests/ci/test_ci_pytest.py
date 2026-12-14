import subprocess
import sys

import pytest
from ci_policy import CiPolicyError
from ci_pytest import cli_pytest_args, run_pytest

RAW_XML = b"""<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite name="pytest" errors="0" failures="0" skipped="0" tests="1">
<testcase classname="tests.contracts.test_example" name="test_ok" time="0" />
</testsuite></testsuites>"""


def test_pytest_runner_seals_and_validates_real_consumer_path(tmp_path):
    xml = tmp_path / "report.xml"
    summary = tmp_path / "summary.json"
    calls = []

    def runner(command):
        calls.append(command)
        xml.write_bytes(RAW_XML)
        return subprocess.CompletedProcess(command, 0)

    result = run_pytest(
        "linux-x64",
        xml,
        summary,
        ["tests/contracts", "-q"],
        runner=runner,
        expected_counts={"contracts": 1},
    )

    assert result == 0
    assert calls[0][:3] == [sys.executable, "-m", "pytest"]
    assert calls[0][3:5] == ["tests/contracts", "-q"]
    assert calls[0][-1] == f"--junitxml={xml}"
    assert summary.is_file()


def test_pytest_runner_preserves_test_failure_after_valid_report(tmp_path):
    xml = tmp_path / "report.xml"
    summary = tmp_path / "summary.json"

    def runner(_command):
        xml.write_bytes(RAW_XML)
        return subprocess.CompletedProcess(_command, 7)

    result = run_pytest(
        "linux-x64",
        xml,
        summary,
        [],
        runner=runner,
        expected_counts={"contracts": 1},
    )
    assert result == 7


def test_cli_separator_is_removed_but_pytest_options_are_preserved():
    assert cli_pytest_args(["--", "tests/ci", "--basetemp", "pytest-output"]) == [
        "tests/ci",
        "--basetemp",
        "pytest-output",
    ]
    assert cli_pytest_args(["tests/ci"]) == ["tests/ci"]


def test_pytest_runner_rejects_missing_report_and_validation_failure(tmp_path):
    xml = tmp_path / "report.xml"
    summary = tmp_path / "summary.json"

    def missing_report(_command):
        return subprocess.CompletedProcess(_command, 0)

    with pytest.raises(CiPolicyError, match="report-io-error"):
        run_pytest(
            "linux-x64",
            xml,
            summary,
            [],
            runner=missing_report,
            expected_counts={"contracts": 1},
        )

    def bad_report(_command):
        xml.write_bytes(b"not xml")
        return subprocess.CompletedProcess(_command, 0)

    with pytest.raises(CiPolicyError, match="malformed-report"):
        run_pytest(
            "linux-x64",
            xml,
            summary,
            [],
            runner=bad_report,
            expected_counts={"contracts": 1},
        )
