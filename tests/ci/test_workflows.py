import re
from pathlib import Path

from ci_policy import BROWSER_LANES, CORE_LANES, REQUIRED_NEEDS

ROOT = Path(__file__).resolve().parents[2]
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
DEPENDENCY_PATH = ROOT / ".github" / "workflows" / "dependency-review.yml"


def ci_text():
    return CI_PATH.read_text(encoding="utf-8")


def job_block(job):
    text = ci_text()
    match = re.search(rf"^  {re.escape(job)}:\s*$", text, re.MULTILINE)
    assert match is not None, job
    next_job = re.search(r"^  [a-z][a-z0-9-]+:\s*$", text[match.end() :], re.MULTILINE)
    end = len(text) if next_job is None else match.end() + next_job.start()
    return text[match.start() : end]


def test_ci_triggers_and_permissions_are_safe_and_unfiltered():
    text = ci_text()
    assert re.search(r"^  pull_request:\s*\n    branches: \[main\]", text, re.MULTILINE)
    assert re.search(r"^  push:\s*\n    branches: \[main\]", text, re.MULTILINE)
    assert "pull_request_target" not in text
    assert "paths:" not in text
    assert "paths-ignore:" not in text
    assert "secrets." not in text
    assert "contents: write" not in text
    assert "id-token:" not in text
    assert "security-events: write" not in text
    assert re.search(r"^permissions:\s*\n  contents: read", text, re.MULTILINE)
    assert "codeql-action" not in text


def test_all_run_steps_use_cross_platform_bash():
    text = ci_text()
    assert re.search(r"^defaults:\s*\n  run:\s*\n    shell: bash", text, re.MULTILINE)
    assert "shell: pwsh" not in text
    assert "shell: powershell" not in text


def test_concurrency_cannot_displace_pending_main_pushes():
    text = ci_text()
    assert "github.event.number" in text
    assert "github.sha" in text
    assert "cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in text


def test_exact_job_registry_and_final_gate():
    text = ci_text()
    jobs_text = text.split("jobs:", 1)[1]
    job_ids = set(re.findall(r"^  ([a-z][a-z0-9-]+):\s*$", jobs_text, re.MULTILINE))
    assert job_ids == {*REQUIRED_NEEDS, "all-required-checks"}
    gate = job_block("all-required-checks")
    assert "if: always()" in gate
    for needed in REQUIRED_NEEDS:
        assert re.search(rf"\b{re.escape(needed)}\b", gate)
    assert "NEEDS_JSON: ${{ toJSON(needs) }}" in gate
    assert "ci_gate.py" in gate


def test_every_job_has_a_timeout():
    for job in [*REQUIRED_NEEDS, "all-required-checks"]:
        assert "timeout-minutes:" in job_block(job), job


def test_core_and_browser_matrices_match_static_policy_exactly():
    core = job_block("core-tests")
    browsers = job_block("browser-compatibility")
    for lane in CORE_LANES:
        assert core.count(f"id: {lane.id}") == 1
        assert f"runner: {lane.runner}" in core
    for lane in BROWSER_LANES:
        assert browsers.count(f"id: {lane.id}") == 1
        assert browsers.count(f"core_id: {lane.core_id}") >= 1
        assert browsers.count(f"browser: {lane.browser}") >= 1
    assert "linux-arm64-edge" not in browsers
    assert "fail-fast: false" in core
    assert "fail-fast: false" in browsers
    assert "if: ${{ matrix" not in core
    assert "if: ${{ matrix" not in browsers


def test_quality_runtime_and_security_consumers_are_wired():
    quality = job_block("quality")
    assert "ruff check --fix" in quality
    assert "ruff format" in quality
    assert "check_generated" in quality
    assert "diff.external" in quality
    assert "git ls-files --others --exclude-standard -z" in quality
    core = job_block("core-tests")
    assert "ci_environment.py" in core
    assert "ci_pytest.py" in core
    assert "compileall" in core
    assert "uv sync --locked" in core
    assert "--locked --frozen" not in core
    assert "uv lock --check" in core
    assert "uv run --no-sync" in core
    security = job_block("security")
    assert "--no-dev" in security
    assert "--all-groups" in security
    assert "pip_audit" in security
    assert "--require-hashes" in security
    assert "--disable-pip" in security
    assert "ruff check" in security


def test_every_uv_job_receives_python_and_uses_valid_locked_sync():
    text = ci_text()
    setup_action = "uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0"
    install_count = text.count("name: Install exact locked environment")
    assert install_count > 0
    assert text.count(setup_action) == install_count
    assert text.count('python-version: "3.14.10"') == install_count
    assert "uv python install" not in text
    assert "--locked --frozen" not in text
    assert text.count("uv sync --locked") == install_count


def test_browser_and_edge_unavailability_jobs_use_real_probes():
    browsers = job_block("browser-compatibility")
    assert "ci_browser.py" in browsers
    controller = (ROOT / ".github" / "scripts" / "ci_browser.py").read_text(encoding="utf-8")
    assert "browser_websocket_probe.py" in controller
    availability = job_block("edge-linux-arm64-availability")
    assert "ci_edge_availability.py" in availability
    edge_script = (ROOT / ".github" / "scripts" / "ci_edge_availability.py").read_text(
        encoding="utf-8"
    )
    assert "packages.microsoft.com/repos/edge-stable/dists/stable" in edge_script


def test_every_action_is_pinned_to_a_full_verified_sha_with_version_comment():
    for text in (ci_text(), DEPENDENCY_PATH.read_text(encoding="utf-8")):
        uses = re.findall(r"uses:\s*([^\s]+)", text)
        assert uses
        for use in uses:
            _reference, version = use.rsplit("@", 1)
            assert re.fullmatch(r"[0-9a-f]{40}", version), use
            assert re.search(rf"uses:\s*{re.escape(use)}\s+#\s*\S+", text)


def upload_artifact_paths(text):
    paths = []
    for block in text.split("uses: actions/upload-artifact")[1:]:
        match = re.search(r"^\s+path: ([^\n]+)$", block, re.MULTILINE)
        assert match is not None
        paths.append(match.group(1))
    return paths


def test_artifact_path_parser_handles_each_upload_independently():
    sample = (
        "- uses: actions/upload-artifact@one\n  with:\n    path: summary/first.json\n"
        "- uses: actions/upload-artifact@two\n  with:\n    path: unsafe/second.json\n"
    )
    assert upload_artifact_paths(sample) == ["summary/first.json", "unsafe/second.json"]


def test_artifacts_are_sanitised_and_no_raw_profiles_or_protocol_data_are_uploaded():
    text = ci_text()
    assert "upload-artifact" in text
    forbidden = ["browser-profile", "DevToolsActivePort", "cdp-trace", "crash-dump", ".env"]
    for value in forbidden:
        assert value not in text
    paths = upload_artifact_paths(text)
    assert paths
    assert all("summary" in path for path in paths)


def test_dependency_review_is_pr_only_least_privilege_and_separate():
    text = DEPENDENCY_PATH.read_text(encoding="utf-8")
    assert "pull_request" in text
    assert not re.search(r"^  push:", text, re.MULTILINE)
    assert "pull_request_target" not in text
    assert "dependency-review-action" in text
    assert re.search(r"^permissions:\s*\n  contents: read", text, re.MULTILINE)
    assert "codeql-action" not in text
