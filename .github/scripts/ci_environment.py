"""Assert the exact native Python/runtime lane and emit non-sensitive evidence."""

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BROWSER_HELPERS = ROOT / "tests" / "platform-security"
if str(BROWSER_HELPERS) not in sys.path:
    sys.path.insert(0, str(BROWSER_HELPERS))

from browser_identity import normalise_architecture, running_process_architecture  # noqa: E402
from ci_policy import CORE_BY_ID, CiPolicyError  # noqa: E402

RUNNER_OS = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}


def environment_summary(lane_id, *, version_info, interpreter_arch, environ):
    """Fail on any patch, OS, architecture, or metadata mismatch."""
    if lane_id not in CORE_BY_ID:
        raise CiPolicyError("unknown-lane")
    lane = CORE_BY_ID[lane_id]
    if tuple(version_info[:3]) != (3, 14, 10):
        raise CiPolicyError("python-version-mismatch")
    runner_image = environ.get("ImageVersion")
    runner_os = environ.get("RUNNER_OS")
    runner_arch = environ.get("RUNNER_ARCH")
    if not runner_image or not runner_os or not runner_arch:
        raise CiPolicyError("runner-metadata-missing")
    if runner_os != RUNNER_OS[lane.os_family]:
        raise CiPolicyError("runner-os-mismatch")
    expected_arch = normalise_architecture(lane.arch)
    if normalise_architecture(runner_arch) != expected_arch:
        raise CiPolicyError("binary-architecture-mismatch")
    interpreter_arch = normalise_architecture(interpreter_arch)
    if interpreter_arch != expected_arch:
        raise CiPolicyError("binary-architecture-mismatch")
    if len(runner_image) > 64:
        raise CiPolicyError("runner-metadata-missing")
    return {
        "lane": lane_id,
        "runnerOs": runner_os,
        "runnerImage": runner_image,
        "runnerArchitecture": expected_arch,
        "pythonVersion": ".".join(str(part) for part in version_info[:3]),
        "pythonArchitecture": interpreter_arch,
        "exactRuntimeVerified": True,
    }


def collect_environment(lane_id):
    return environment_summary(
        lane_id,
        version_info=sys.version_info,
        interpreter_arch=running_process_architecture(os.getpid(), sys.platform),
        environ=os.environ,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lane", required=True)
    args = parser.parse_args()
    try:
        summary = collect_environment(args.lane)
    except (CiPolicyError, RuntimeError, OSError) as error:
        code = str(error) if isinstance(error, CiPolicyError) else "runtime-evidence-error"
        parser.exit(1, f"CI runtime check failed: {code}\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
