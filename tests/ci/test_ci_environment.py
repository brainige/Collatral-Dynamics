import pytest
from ci_environment import environment_summary
from ci_policy import CiPolicyError

ENV = {
    "RUNNER_ARCH": "X64",
    "ImageVersion": "20261213.1.0",
    "RUNNER_OS": "Linux",
}


def test_environment_accepts_exact_python_and_native_lane():
    report = environment_summary(
        "linux-x64",
        version_info=(3, 14, 10, "final", 0),
        interpreter_arch="x64",
        environ=ENV,
    )
    assert report == {
        "lane": "linux-x64",
        "runnerOs": "Linux",
        "runnerImage": "20261213.1.0",
        "runnerArchitecture": "x64",
        "pythonVersion": "3.14.10",
        "pythonArchitecture": "x64",
        "exactRuntimeVerified": True,
    }


def test_environment_rejects_wrong_python_patch():
    with pytest.raises(CiPolicyError, match="python-version-mismatch"):
        environment_summary(
            "macos-intel",
            version_info=(3, 14, 7, "final", 0),
            interpreter_arch="x64",
            environ=ENV,
        )


def test_environment_rejects_wrong_running_architecture():
    with pytest.raises(CiPolicyError, match="binary-architecture-mismatch"):
        environment_summary(
            "linux-arm64",
            version_info=(3, 14, 10, "final", 0),
            interpreter_arch="x64",
            environ={**ENV, "RUNNER_ARCH": "ARM64"},
        )


def test_environment_rejects_runner_os_mismatch():
    with pytest.raises(CiPolicyError, match="runner-os-mismatch"):
        environment_summary(
            "linux-x64",
            version_info=(3, 14, 10, "final", 0),
            interpreter_arch="x64",
            environ={**ENV, "RUNNER_OS": "Windows"},
        )


def test_environment_rejects_missing_or_ambiguous_runner_metadata():
    with pytest.raises(CiPolicyError, match="runner-metadata-missing"):
        environment_summary(
            "linux-x64",
            version_info=(3, 14, 10, "final", 0),
            interpreter_arch="x64",
            environ={"RUNNER_ARCH": "X64", "RUNNER_OS": "Linux"},
        )
    with pytest.raises(CiPolicyError, match="runner-os-mismatch"):
        environment_summary(
            "linux-x64",
            version_info=(3, 14, 10, "final", 0),
            interpreter_arch="x64",
            environ={**ENV, "RUNNER_OS": "linux"},
        )
