"""Fail-closed changed-file detection that never reduces required coverage."""

import argparse
import json
import re
import subprocess

from ci_policy import CiPolicyError, classify_paths, parse_nul_paths


class AffectedAreaError(CiPolicyError):
    """A safe changed-file history or parsing failure."""


def _revision(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-fA-F]{40}", value) is None:
        raise AffectedAreaError("invalid-revision")
    return value


def _run_git(command):
    return subprocess.run(  # noqa: S603 - fixed executable, arguments, and validated revisions
        command,
        check=False,
        capture_output=True,
        timeout=30,
    )


def _result(runner_result):
    if isinstance(runner_result, dict):
        return runner_result.get("returncode"), runner_result.get("stdout", b"")
    return runner_result.returncode, runner_result.stdout


def _call(runner, command):
    returncode, stdout = _result(runner(command))
    if returncode != 0:
        raise AffectedAreaError("history-unavailable")
    return stdout


def collect_changed_paths(event, base, head, runner=None):
    """Return changed paths or raise a stable error with no Git stderr leakage."""
    runner = _run_git if runner is None else runner
    base = _revision(base)
    head = _revision(head)
    if set(base) == {"0"} or set(head) == {"0"}:
        raise AffectedAreaError("initial-or-missing-history")
    if event == "pull_request":
        merge_output = _call(runner, ["git", "merge-base", base, head])
        try:
            merge_base = merge_output.decode("ascii").strip()
        except UnicodeDecodeError:
            raise AffectedAreaError("history-unavailable") from None
        merge_base = _revision(merge_base)
        diff_start = merge_base
    elif event == "push":
        returncode, _ = _result(runner(["git", "merge-base", "--is-ancestor", base, head]))
        if returncode != 0:
            raise AffectedAreaError("history-unavailable")
        diff_start = base
    else:
        raise AffectedAreaError("unsupported-event")
    output = _call(
        runner,
        ["git", "diff", "--name-only", "-z", "--no-renames", diff_start, head, "--"],
    )
    return parse_nul_paths(output)


def build_affected_report(event, base, head, runner=None):
    """Build a filename-free report; every result still selects the full suite."""
    try:
        paths = collect_changed_paths(event, base, head, runner)
        report = classify_paths(paths)
        report.update({"event": event, "changedFileCount": len(paths)})
        return report
    except CiPolicyError as error:
        return {
            "status": "fallback",
            "event": event,
            "fullSuite": True,
            "controlsExecution": False,
            "areas": [],
            "unknownPathCount": None,
            "changedFileCount": None,
            "fullReasons": ["all-required-checks-run-on-every-change", "full-fallback"],
            "fallbackReason": str(error),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args()
    report = build_affected_report(args.event, args.base, args.head)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
