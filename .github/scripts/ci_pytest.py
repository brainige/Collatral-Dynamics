"""Run the full pytest consumer, then seal and validate its external JUnit report."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

from ci_junit import validate_file
from ci_policy import CiPolicyError


def _run(command):
    return subprocess.run(command, check=False)  # noqa: S603 - fixed interpreter and pytest module


def _write_summary(path, report):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(path)


def run_pytest(lane_id, xml_path, summary_path, pytest_args, *, runner=None, **validation_options):
    """Run every selected test, validate evidence even on failure, and preserve its exit."""
    xml_path = Path(xml_path)
    summary_path = Path(summary_path)
    command = [
        sys.executable,
        "-m",
        "pytest",
        *pytest_args,
        f"--junitxml={xml_path}",
    ]
    completed = (_run if runner is None else runner)(command)
    try:
        report = validate_file(xml_path, summary_path, lane_id, **validation_options)
    except OSError:
        raise CiPolicyError("report-io-error") from None
    report["pytestExitCode"] = completed.returncode
    if completed.returncode != 0:
        report["status"] = "failed"
    _write_summary(summary_path, report)
    return completed.returncode


def cli_pytest_args(values):
    """Remove only argparse's leading separator, preserving every pytest option."""
    values = list(values)
    if values and values[0] == "--":
        return values[1:]
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lane", required=True)
    parser.add_argument("--xml", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        status = run_pytest(args.lane, args.xml, args.summary, cli_pytest_args(args.pytest_args))
    except (CiPolicyError, OSError) as error:
        code = str(error) if isinstance(error, CiPolicyError) else "pytest-runner-io-error"
        parser.exit(1, f"CI pytest evidence failed: {code}\n")
    summary = json.loads(args.summary.read_text(encoding="utf-8"))
    print(json.dumps(summary, sort_keys=True))
    raise SystemExit(status)


if __name__ == "__main__":
    main()
