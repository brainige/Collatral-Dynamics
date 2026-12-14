import json
from pathlib import Path

import pytest
from ci_affected import AffectedAreaError, build_affected_report, collect_changed_paths
from ci_gate import evaluate_gate_json
from ci_policy import (
    BROWSER_LANES,
    CORE_LANES,
    REQUIRED_NEEDS,
    CiPolicyError,
    classify_paths,
    concurrency_group,
    evaluate_gate,
    non_windows_not_applicable,
    parse_nul_paths,
)


def completed(command, returncode=0, stdout=b""):
    return {"command": command, "returncode": returncode, "stdout": stdout}


def test_core_matrix_has_exact_six_native_lanes():
    assert [lane.id for lane in CORE_LANES] == [
        "windows-x64",
        "windows-arm64",
        "linux-x64",
        "linux-arm64",
        "macos-intel",
        "macos-apple",
    ]
    assert {lane.runner for lane in CORE_LANES} == {
        "windows-2025",
        "windows-11-arm",
        "ubuntu-24.04",
        "ubuntu-24.04-arm",
        "macos-26-intel",
        "macos-26",
    }
    assert [lane.arch for lane in CORE_LANES] == ["x64", "arm64", "x64", "arm64", "x64", "arm64"]


def test_browser_matrix_has_exact_17_real_combinations_and_no_edge_arm_substitute():
    ids = [lane.id for lane in BROWSER_LANES]
    assert len(ids) == 17
    assert len(set(ids)) == 17
    assert "linux-arm64-edge" not in ids
    assert {lane.browser for lane in BROWSER_LANES} == {"chrome", "edge", "brave"}
    for core_id in ("windows-x64", "windows-arm64", "linux-x64", "macos-intel", "macos-apple"):
        assert sum(lane.core_id == core_id for lane in BROWSER_LANES) == 3
    assert [lane.browser for lane in BROWSER_LANES if lane.core_id == "linux-arm64"] == [
        "chrome",
        "brave",
    ]


def test_gate_accepts_only_the_exact_successful_need_set():
    needs = {job: {"result": "success", "outputs": {"ignored": "ok"}} for job in REQUIRED_NEEDS}
    report = evaluate_gate(needs)
    assert report["status"] == "success"
    assert report["checkedJobCount"] == len(REQUIRED_NEEDS)
    assert report["browserPassCount"] == 17


@pytest.mark.parametrize("status", ["failure", "cancelled", "skipped", "timed_out", ""])
def test_gate_rejects_every_non_success_result(status):
    needs = {job: {"result": "success"} for job in REQUIRED_NEEDS}
    needs["core-tests"]["result"] = status
    with pytest.raises(CiPolicyError, match="core-tests"):
        evaluate_gate(needs)


@pytest.mark.parametrize("mutation", ["missing", "extra", "result-missing", "not-object"])
def test_gate_rejects_missing_extra_and_malformed_results(mutation):
    needs = {job: {"result": "success"} for job in REQUIRED_NEEDS}
    if mutation == "missing":
        del needs["security"]
    elif mutation == "extra":
        needs["unexpected"] = {"result": "success"}
    elif mutation == "result-missing":
        needs["security"] = {}
    else:
        needs["security"] = "success"
    with pytest.raises(CiPolicyError):
        evaluate_gate(needs)


def test_gate_rejects_an_empty_or_non_mapping_input():
    with pytest.raises(CiPolicyError):
        evaluate_gate({})
    with pytest.raises(CiPolicyError):
        evaluate_gate(json.dumps({"core-tests": "success"}))


def test_gate_json_consumer_parses_real_needs_json_and_rejects_bad_json():
    needs = {job: {"result": "success"} for job in REQUIRED_NEEDS}
    assert evaluate_gate_json(json.dumps(needs))["status"] == "success"
    with pytest.raises(CiPolicyError, match="malformed-needs-json"):
        evaluate_gate_json("{")
    with pytest.raises(CiPolicyError):
        evaluate_gate_json("[]")


def test_main_runs_are_independent_and_prs_cancel_only_the_same_pr():
    first = concurrency_group("push", "a" * 40, None)
    second = concurrency_group("push", "b" * 40, None)
    third = concurrency_group("push", "c" * 40, None)
    assert len({first[0], second[0], third[0]}) == 3
    assert first[1] is second[1] is third[1] is False
    assert concurrency_group("pull_request", "a" * 40, 17) == ("ci-pr-17", True)


@pytest.mark.parametrize(
    ("event", "sha", "number"),
    [("push", "bad", None), ("pull_request", "a" * 40, 0), ("workflow_dispatch", "a" * 40, None)],
)
def test_concurrency_rejects_unknown_or_ambiguous_events(event, sha, number):
    with pytest.raises(CiPolicyError):
        concurrency_group(event, sha, number)


def test_nul_path_parser_preserves_unusual_names_and_old_and_new_paths():
    paths = parse_nul_paths(b"contracts/old name.py\0tests/ci/line\nbreak.py\0")
    assert paths == ("contracts/old name.py", "tests/ci/line\nbreak.py")


@pytest.mark.parametrize("payload", [b"without-final-nul", b"double\0\0nul\0", b"\xff\0"])
def test_nul_path_parser_rejects_malformed_git_output(payload):
    with pytest.raises(CiPolicyError):
        parse_nul_paths(payload)


def test_affected_areas_are_report_only_and_full_suite_is_always_selected():
    report = classify_paths(
        [
            "contracts/models/person.py",
            "backend/security/paths.py",
            "tests/platform-security/test_paths.py",
            "docs/testing.md",
        ]
    )
    assert report["fullSuite"] is True
    assert report["areas"] == ["contracts", "documentation", "platform-security"]
    assert report["unknownPathCount"] == 0
    assert report["controlsExecution"] is False


@pytest.mark.parametrize(
    "path",
    [
        "unknown/file.py",
        ".github/workflows/ci.yml",
        "tests/ci/test_ci_policy.py",
        "pyproject.toml",
        "uv.lock",
        ".python-version",
        "submodules/example",
    ],
)
def test_unknown_workflow_ci_and_dependency_paths_fail_over_to_full(path):
    report = classify_paths([path])
    assert report["fullSuite"] is True
    assert "full-fallback" in report["fullReasons"]


def test_pr_diff_uses_merge_base_and_nul_no_rename_output():
    base = "1" * 40
    head = "2" * 40
    merge = "3" * 40
    calls = []

    def runner(command):
        calls.append(command)
        if command[:2] == ["git", "merge-base"]:
            return completed(command, stdout=(merge + "\n").encode())
        return completed(command, stdout=b"old.py\0new.py\0")

    assert collect_changed_paths("pull_request", base, head, runner) == ("old.py", "new.py")
    assert calls == [
        ["git", "merge-base", base, head],
        ["git", "diff", "--name-only", "-z", "--no-renames", merge, head, "--"],
    ]


def test_push_diff_rejects_non_ancestor_history():
    before = "1" * 40
    after = "2" * 40

    def runner(command):
        if command[:3] == ["git", "merge-base", "--is-ancestor"]:
            return completed(command, returncode=1)
        raise AssertionError("Diff must not run for ambiguous history")

    with pytest.raises(AffectedAreaError, match="history-unavailable"):
        collect_changed_paths("push", before, after, runner)


def test_zero_before_sha_returns_a_fail_closed_report_without_git():
    report = build_affected_report("push", "0" * 40, "2" * 40, lambda _: None)
    assert report["status"] == "fallback"
    assert report["fullSuite"] is True
    assert report["changedFileCount"] is None
    assert report["fallbackReason"] == "initial-or-missing-history"


def test_missing_history_becomes_a_full_report_not_an_empty_diff():
    def runner(_command):
        return completed(_command, returncode=128)

    report = build_affected_report("push", "1" * 40, "2" * 40, runner)
    assert report["status"] == "fallback"
    assert report["fullSuite"] is True
    assert report["changedFileCount"] is None


def test_malformed_paths_become_a_full_report_without_a_filename_leak():
    def runner(command):
        if command[:3] == ["git", "merge-base", "--is-ancestor"]:
            return completed(command)
        return completed(command, stdout=b"not-terminated")

    report = build_affected_report("push", "1" * 40, "2" * 40, runner)
    assert report["status"] == "fallback"
    assert "not-terminated" not in json.dumps(report)


def test_non_windows_registry_covers_whole_windows_only_modules_and_exact_helpers():
    nodes = {
        "tests/platform-security/test_paths.py::test_any_windows_path_case",
        "tests/platform-security/test_windows_acl.py::test_any_windows_acl_case",
        "tests/platform-security/test_helper_publication.py::test_os_probe_uses_sibling_script_without_overriding_execution_policy",
        "tests/platform-security/test_server.py::test_cross_platform_server_case",
    }
    expected = nodes - {"tests/platform-security/test_server.py::test_cross_platform_server_case"}
    assert non_windows_not_applicable(nodes) == expected


def test_windows_only_modules_skip_before_fixture_setup():
    root = Path(__file__).resolve().parents[2]
    for filename in ("test_paths.py", "test_windows_acl.py"):
        source = (root / "tests" / "platform-security" / filename).read_text(encoding="utf-8")
        assert "pytestmark = pytest.mark.skipif(" in source
        assert 'os.name != "nt"' in source
