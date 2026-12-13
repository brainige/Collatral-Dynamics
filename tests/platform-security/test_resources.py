import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from threading import Barrier

import pytest

from backend.security.resources import (
    MAX_TEMPORARY_OPERATION_BYTES,
    MAX_TEMPORARY_TOTAL_BYTES,
    AsyncGeneration,
    AsyncResultGuard,
    AsyncResultIdentity,
    JobBudget,
    PreCommitBarrier,
    ResourceRejection,
    TemporaryBudget,
)


def test_resource_rejection_exposes_only_safe_status_and_code():
    rejection = ResourceRejection(429, "APPLICATION_JOB_LIMIT_REACHED")

    assert rejection.status == 429
    assert rejection.code == "APPLICATION_JOB_LIMIT_REACHED"
    assert str(rejection) == "APPLICATION_JOB_LIMIT_REACHED"
    assert "private-canary" not in repr(rejection)


@pytest.mark.parametrize("status", [True, 199, 302, 600, 429.0, "429"])
def test_resource_rejection_rejects_invalid_status(status):
    with pytest.raises(ValueError):
        ResourceRejection(status, "JOB_LIMIT_REACHED")


@pytest.mark.parametrize("code", [True, None, "", "lowercase", "HAS SPACE", "x" * 65])
def test_resource_rejection_rejects_invalid_code(code):
    with pytest.raises(ValueError):
        ResourceRejection(429, code)


@pytest.mark.parametrize(
    ("application_limit", "per_session_limit"),
    [
        (True, 2),
        (4, False),
        (0, 2),
        (4, 0),
        (-1, 2),
        (4, -1),
        (5, 2),
        (4, 3),
        (4.0, 2),
        (4, 2.0),
        ("4", 2),
        (4, "2"),
    ],
)
def test_job_budget_limits_are_positive_integers_configurable_only_downward(
    application_limit, per_session_limit
):
    with pytest.raises(ValueError):
        JobBudget(application_limit, per_session_limit)


def test_job_limits_cannot_be_changed_after_validation():
    budget = JobBudget(2, 1)

    with pytest.raises(AttributeError):
        budget.application_limit = 4
    with pytest.raises(AttributeError):
        budget.per_session_limit = 2

    assert budget.application_limit == 2
    assert budget.per_session_limit == 1


def test_last_application_lease_is_exact_and_capacity_recovers_after_release():
    budget = JobBudget()
    first = budget.acquire("session-a")
    second = budget.acquire("session-b")
    third = budget.acquire("session-c")
    fourth = budget.acquire("session-d")

    assert budget.active_total == 4
    with pytest.raises(ResourceRejection) as caught:
        budget.acquire("session-e")
    assert caught.value.status == 429
    assert caught.value.code == "APPLICATION_JOB_LIMIT_REACHED"
    assert caught.value.retryable
    assert budget.active_total == 4

    fourth.release()
    replacement = budget.acquire("session-e")
    assert budget.active_total == 4

    for lease in (first, second, third, replacement):
        lease.release()
    assert budget.active_total == 0


def test_per_session_limit_does_not_consume_application_capacity_on_rejection():
    budget = JobBudget()
    first = budget.acquire("session-a")
    second = budget.acquire("session-a")

    with pytest.raises(ResourceRejection) as caught:
        budget.acquire("session-a")

    assert caught.value.status == 429
    assert caught.value.code == "SESSION_JOB_LIMIT_REACHED"
    assert budget.active_total == 2
    assert budget.active_for("session-a") == 2

    first.release()
    third = budget.acquire("session-a")
    assert budget.active_for("session-a") == 2
    second.release()
    third.release()
    assert budget.active_for("session-a") == 0


def test_concurrent_acquisition_awards_only_the_last_lease():
    budget = JobBudget()
    held = [budget.acquire(f"held-{index}") for index in range(3)]
    barrier = Barrier(9)

    def acquire(index):
        barrier.wait(timeout=5)
        try:
            return budget.acquire(f"contender-{index}")
        except ResourceRejection as rejection:
            return rejection

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [executor.submit(acquire, index) for index in range(8)]
        barrier.wait(timeout=5)
        results = [future.result(timeout=10) for future in futures]

    leases = [result for result in results if not isinstance(result, ResourceRejection)]
    rejections = [result for result in results if isinstance(result, ResourceRejection)]
    assert len(leases) == 1
    assert len(rejections) == 7
    assert all(item.code == "APPLICATION_JOB_LIMIT_REACHED" for item in rejections)
    assert budget.active_total == 4

    leases[0].release()
    assert budget.active_total == 3
    for lease in held:
        lease.release()
    assert budget.active_total == 0


def test_release_is_idempotent_even_when_called_concurrently():
    budget = JobBudget()
    lease = budget.acquire("session-a")
    barrier = Barrier(9)

    def release():
        barrier.wait(timeout=5)
        lease.release()

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [executor.submit(release) for _ in range(8)]
        barrier.wait(timeout=5)
        for future in futures:
            future.result(timeout=10)

    lease.release()
    assert lease.released
    assert budget.active_total == 0
    assert budget.active_for("session-a") == 0

    replacement = budget.acquire("session-a")
    replacement.release()
    assert budget.active_total == 0


def test_context_manager_releases_capacity_on_failure():
    budget = JobBudget()

    with pytest.raises(RuntimeError), budget.acquire("session-a"):
        assert budget.active_total == 1
        raise RuntimeError("dummy failure")

    assert budget.active_total == 0
    replacement = budget.acquire("session-a")
    replacement.release()


@pytest.mark.parametrize("session_id", [None, True, 1, "", b"session"])
def test_job_budget_rejects_invalid_session_identifiers(session_id):
    budget = JobBudget()
    with pytest.raises(ValueError):
        budget.acquire(session_id)
    with pytest.raises(ValueError):
        budget.active_for(session_id)
    assert budget.active_total == 0


GIB = 1024**3


def ample_space():
    return 100 * GIB, 100 * GIB


def test_default_temporary_limits_accept_exact_bytes_without_large_files():
    assert MAX_TEMPORARY_OPERATION_BYTES == 2 * GIB
    assert MAX_TEMPORARY_TOTAL_BYTES == 4 * GIB
    budget = TemporaryBudget(ample_space)

    budget.charge("operation-a", 2 * GIB)
    budget.charge("operation-b", 2 * GIB)

    assert budget.used_by("operation-a") == 2 * GIB
    assert budget.used_by("operation-b") == 2 * GIB
    assert budget.total_used == 4 * GIB

    budget.release("operation-a", 2 * GIB)
    budget.release("operation-b", 2 * GIB)
    assert budget.total_used == 0


def test_per_operation_overflow_has_no_accounting_side_effect():
    budget = TemporaryBudget(ample_space, per_operation_limit=8, total_limit=16)

    budget.charge("operation-a", 8)
    with pytest.raises(ResourceRejection) as caught:
        budget.charge("operation-a", 1)

    assert caught.value.status == 429
    assert caught.value.code == "TEMPORARY_OPERATION_LIMIT_EXCEEDED"
    assert budget.used_by("operation-a") == 8
    assert budget.total_used == 8
    budget.release("operation-a", 8)


def test_total_overflow_has_no_accounting_side_effect_and_does_not_measure_disk():
    measurements = 0

    def measure():
        nonlocal measurements
        measurements += 1
        return ample_space()

    budget = TemporaryBudget(measure, per_operation_limit=8, total_limit=16)
    budget.charge("operation-a", 8)
    budget.charge("operation-b", 8)
    assert measurements == 2

    with pytest.raises(ResourceRejection) as caught:
        budget.charge("operation-c", 1)

    assert caught.value.code == "TEMPORARY_TOTAL_LIMIT_EXCEEDED"
    assert measurements == 2
    assert budget.used_by("operation-c") == 0
    assert budget.total_used == 16


def test_partial_and_full_release_restore_exact_capacity():
    budget = TemporaryBudget(ample_space, per_operation_limit=10, total_limit=20)
    budget.charge("operation-a", 10)

    budget.release("operation-a", 4)
    assert budget.used_by("operation-a") == 6
    assert budget.total_used == 6

    with pytest.raises(ValueError):
        budget.release("operation-a", 7)
    assert budget.used_by("operation-a") == 6
    assert budget.total_used == 6

    budget.release("operation-a", 6)
    assert budget.used_by("operation-a") == 0
    assert budget.total_used == 0
    budget.charge("operation-a", 10)
    assert budget.total_used == 10


def test_one_operation_cannot_release_another_operations_charge():
    budget = TemporaryBudget(ample_space, per_operation_limit=10, total_limit=20)
    budget.charge("operation-a", 10)

    with pytest.raises(ValueError):
        budget.release("operation-b", 1)

    assert budget.total_used == 10
    assert budget.used_by("operation-a") == 10


@pytest.mark.parametrize(
    ("total", "free"),
    [
        (10 * GIB, GIB),
        (100 * GIB, 10 * GIB),
        (100 * GIB + 10, 10 * GIB + 1),
    ],
)
def test_free_space_exact_threshold_is_accepted_without_a_new_charge(total, free):
    budget = TemporaryBudget(lambda: (total, free))
    budget.check_free_space()
    with pytest.raises(ResourceRejection) as caught:
        budget.charge("operation-a", 1)
    assert caught.value.code == "INSUFFICIENT_DISK_SPACE"
    assert budget.total_used == 0


def test_charge_that_ends_exactly_at_the_free_space_threshold_is_accepted():
    budget = TemporaryBudget(lambda: (10 * GIB, GIB + 1))
    budget.charge("operation-a", 1)
    assert budget.total_used == 1
    assert budget.used_by("operation-a") == 1


def test_charge_larger_than_free_space_fails_without_changing_counters():
    budget = TemporaryBudget(lambda: (10 * GIB, GIB))
    with pytest.raises(ResourceRejection) as caught:
        budget.charge("operation-a", GIB + 1)
    assert caught.value.code == "INSUFFICIENT_DISK_SPACE"
    assert budget.total_used == 0
    assert budget.used_by("operation-a") == 0


@pytest.mark.parametrize(
    ("total", "free"),
    [
        (10 * GIB, GIB - 1),
        (100 * GIB, 10 * GIB - 1),
        (100 * GIB + 10, 10 * GIB),
    ],
)
def test_free_space_below_threshold_aborts_without_charging(total, free):
    budget = TemporaryBudget(lambda: (total, free))

    with pytest.raises(ResourceRejection) as caught:
        budget.charge("operation-a", 1)

    assert caught.value.status == 507
    assert caught.value.code == "INSUFFICIENT_DISK_SPACE"
    assert not caught.value.retryable
    assert budget.total_used == 0
    assert budget.used_by("operation-a") == 0


@pytest.mark.parametrize(
    ("per_operation_limit", "total_limit"),
    [
        (True, 4),
        (2, False),
        (0, 4),
        (2, 0),
        (-1, 4),
        (2, -1),
        (2.0, 4),
        (2, 4.0),
        (MAX_TEMPORARY_OPERATION_BYTES + 1, 4),
        (2, MAX_TEMPORARY_TOTAL_BYTES + 1),
    ],
)
def test_temporary_limits_are_positive_integers_configurable_only_downward(
    per_operation_limit, total_limit
):
    with pytest.raises(ValueError):
        TemporaryBudget(
            ample_space,
            per_operation_limit=per_operation_limit,
            total_limit=total_limit,
        )


def test_temporary_limits_cannot_be_changed_after_validation():
    budget = TemporaryBudget(ample_space, per_operation_limit=2, total_limit=4)

    with pytest.raises(AttributeError):
        budget.per_operation_limit = 8
    with pytest.raises(AttributeError):
        budget.total_limit = 8

    assert budget.per_operation_limit == 2
    assert budget.total_limit == 4


@pytest.mark.parametrize("byte_count", [True, 0, -1, 1.0, "1", None])
def test_temporary_charge_and_release_reject_invalid_byte_counts(byte_count):
    budget = TemporaryBudget(ample_space)
    with pytest.raises(ValueError):
        budget.charge("operation-a", byte_count)
    with pytest.raises(ValueError):
        budget.release("operation-a", byte_count)
    assert budget.total_used == 0


@pytest.mark.parametrize("operation_id", [None, True, 1, "", b"operation"])
def test_temporary_accounting_rejects_invalid_operation_identifiers(operation_id):
    budget = TemporaryBudget(ample_space)
    with pytest.raises(ValueError):
        budget.charge(operation_id, 1)
    with pytest.raises(ValueError):
        budget.release(operation_id, 1)
    with pytest.raises(ValueError):
        budget.used_by(operation_id)
    assert budget.total_used == 0


@pytest.mark.parametrize(
    "measurement",
    [None, (10, True), (True, 1), (0, 0), (10, -1), (10, 11), (10.0, 1), (10,)],
)
def test_invalid_free_space_measurement_fails_without_charging(measurement):
    budget = TemporaryBudget(lambda: measurement)
    with pytest.raises(ValueError):
        budget.charge("operation-a", 1)
    assert budget.total_used == 0


def test_free_space_measurement_is_required():
    with pytest.raises(ValueError):
        TemporaryBudget(None)


def test_free_space_os_error_is_safe_and_does_not_charge():
    def fail_measurement():
        raise OSError("private-canary-C:/outside/token-value")

    budget = TemporaryBudget(fail_measurement)
    with pytest.raises(ResourceRejection) as caught:
        budget.charge("operation-a", 1)
    assert caught.value.status == 507
    assert caught.value.code == "INSUFFICIENT_DISK_SPACE"
    assert "private-canary" not in str(caught.value)
    assert budget.total_used == 0


def test_job_lease_async_context_manager_releases_capacity():
    async def scenario():
        budget = JobBudget()
        async with budget.acquire("session-a") as lease:
            assert not lease.released
            assert budget.active_total == 1
        assert budget.active_total == 0

    asyncio.run(scenario())


def test_pre_commit_refuses_early_input_then_commits_exactly_once():
    final_validated_input = False
    effects = []
    barrier = PreCommitBarrier(lambda: final_validated_input)

    with pytest.raises(ResourceRejection) as early:
        barrier.commit(lambda: effects.append("early"))
    assert early.value.status == 409
    assert early.value.code == "INPUT_NOT_FINAL"
    assert effects == []
    assert not barrier.committed

    final_validated_input = True
    assert barrier.commit(lambda: effects.append("committed")) is None
    assert effects == ["committed"]
    assert barrier.committed

    with pytest.raises(ResourceRejection) as second:
        barrier.commit(lambda: effects.append("second"))
    assert second.value.status == 409
    assert second.value.code == "ALREADY_COMMITTED"
    assert effects == ["committed"]


def test_pre_commit_requires_an_actual_boolean_completion_flag():
    effects = []
    barrier = PreCommitBarrier(lambda: 1)

    with pytest.raises(ResourceRejection) as caught:
        barrier.commit(lambda: effects.append("effect"))

    assert caught.value.code == "INPUT_NOT_FINAL"
    assert effects == []
    assert not barrier.committed


def test_pre_commit_completion_failure_is_safe_and_executes_no_effect():
    effects = []

    def incomplete():
        raise RuntimeError("private-canary")

    barrier = PreCommitBarrier(incomplete)
    with pytest.raises(ResourceRejection) as caught:
        barrier.commit(lambda: effects.append("effect"))

    assert caught.value.code == "INPUT_NOT_FINAL"
    assert "private-canary" not in str(caught.value)
    assert effects == []


def test_pre_commit_is_one_shot_under_concurrency():
    barrier = PreCommitBarrier(lambda: True)
    start = Barrier(9)
    effects = []

    def commit(index):
        start.wait(timeout=5)
        try:
            barrier.commit(lambda: effects.append(index))
            return "committed"
        except ResourceRejection as rejection:
            return rejection

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [executor.submit(commit, index) for index in range(8)]
        start.wait(timeout=5)
        results = [future.result(timeout=10) for future in futures]

    assert results.count("committed") == 1
    rejections = [result for result in results if isinstance(result, ResourceRejection)]
    assert len(rejections) == 7
    assert all(item.code == "ALREADY_COMMITTED" for item in rejections)
    assert len(effects) == 1


def test_pre_commit_rejects_an_async_effect_without_running_it():
    barrier = PreCommitBarrier(lambda: True)
    effects = []

    async def effect():
        effects.append("async")
        return "done"

    with pytest.raises(ResourceRejection) as caught:
        barrier.commit(effect)
    assert caught.value.code == "ASYNC_EFFECT_UNSUPPORTED"
    assert effects == []
    assert not barrier.committed


def test_pre_commit_cancels_a_task_returning_effect_before_rejection():
    barrier = PreCommitBarrier(lambda: True)
    effects = []

    async def scenario():
        async def scheduled_effect():
            effects.append("scheduled")

        def task_returning_effect():
            return asyncio.create_task(scheduled_effect())

        with pytest.raises(ResourceRejection) as caught:
            barrier.commit(task_returning_effect)
        assert caught.value.code == "ASYNC_EFFECT_UNSUPPORTED"
        await asyncio.sleep(0)
        await asyncio.sleep(0)

    asyncio.run(scenario())
    assert effects == []


def test_pre_commit_does_not_retry_an_effect_whose_outcome_is_unknown():
    barrier = PreCommitBarrier(lambda: True)
    effects = []

    def failing_effect():
        effects.append("attempt")
        raise RuntimeError("dummy effect failure")

    with pytest.raises(RuntimeError):
        barrier.commit(failing_effect)
    assert barrier.committed

    with pytest.raises(ResourceRejection) as caught:
        barrier.commit(lambda: effects.append("retry"))
    assert caught.value.code == "ALREADY_COMMITTED"
    assert effects == ["attempt"]


@pytest.mark.parametrize("completion", [None, True, 1, "complete"])
def test_pre_commit_requires_a_completion_callable(completion):
    with pytest.raises(ValueError):
        PreCommitBarrier(completion)


def test_pre_commit_rejects_a_non_callable_effect_without_consuming_the_barrier():
    barrier = PreCommitBarrier(lambda: True)
    with pytest.raises(ValueError):
        barrier.commit(None)
    assert not barrier.committed


WORLD_ID = "123e4567-e89b-42d3-a456-426614174000"
RUN_ID = "123e4567-e89b-42d3-a456-426614174001"
EPOCH_ID = "123e4567-e89b-42d3-a456-426614174002"
OTHER_ID = "123e4567-e89b-42d3-a456-426614174003"


def current_identity():
    return AsyncResultIdentity(WORLD_ID, RUN_ID, EPOCH_ID)


def test_async_result_identity_is_immutable_and_canonical():
    identity = current_identity()

    assert identity.world_id == WORLD_ID
    assert identity.run_id == RUN_ID
    assert identity.epoch_id == EPOCH_ID
    with pytest.raises(FrozenInstanceError):
        identity.world_id = OTHER_ID


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        1,
        "",
        WORLD_ID.upper(),
        WORLD_ID.replace("-", ""),
        "{" + WORLD_ID + "}",
        "00000000-0000-0000-0000-000000000000",
        "123e4567-e89b-12d3-a456-426614174000",
        "123e4567-e89b-42d3-c456-426614174000",
    ],
)
@pytest.mark.parametrize("field", ["world_id", "run_id", "epoch_id"])
def test_async_result_identity_rejects_invalid_uuid_values(field, value):
    values = {"world_id": WORLD_ID, "run_id": RUN_ID, "epoch_id": EPOCH_ID}
    values[field] = value

    with pytest.raises(ValueError):
        AsyncResultIdentity(**values)


def test_async_result_guard_accepts_only_the_current_identity_and_runs_effect_once():
    identity = current_identity()
    guard = AsyncResultGuard(identity)
    effects = []

    assert guard.current == identity
    assert guard.require_current(identity) == identity
    assert guard.apply(identity, lambda: effects.append("current")) is None
    assert effects == ["current"]


@pytest.mark.parametrize("field", ["world_id", "run_id", "epoch_id"])
def test_stale_async_result_never_invokes_effect(field):
    identity = current_identity()
    stale = replace(identity, **{field: OTHER_ID})
    guard = AsyncResultGuard(identity)
    effects = []

    with pytest.raises(ResourceRejection) as caught:
        guard.apply(stale, lambda: effects.append("stale"))

    assert caught.value.status == 409
    assert caught.value.code == "STALE_ASYNC_RESULT"
    assert not caught.value.retryable
    assert effects == []
    assert WORLD_ID not in str(caught.value)
    assert OTHER_ID not in str(caught.value)


def test_late_result_from_previous_guard_cannot_affect_replaced_world():
    old_identity = current_identity()
    new_identity = AsyncResultIdentity(OTHER_ID, RUN_ID, EPOCH_ID)
    generation = AsyncGeneration(old_identity)
    old_guard = AsyncResultGuard(generation)
    new_guard = AsyncResultGuard(generation)
    effects = []

    generation.advance(new_identity)
    assert new_guard.apply(new_identity, lambda: effects.append("new")) is None
    with pytest.raises(ResourceRejection):
        new_guard.apply(old_identity, lambda: effects.append("late"))
    with pytest.raises(ResourceRejection):
        old_guard.apply(old_identity, lambda: effects.append("late-old-guard"))
    assert (
        old_guard.apply(new_identity, lambda: effects.append("current-through-old-guard")) is None
    )

    assert effects == ["new", "current-through-old-guard"]


def test_deferred_preparation_rechecks_generation_before_the_final_effect():
    old_identity = current_identity()
    new_identity = AsyncResultIdentity(OTHER_ID, RUN_ID, EPOCH_ID)
    generation = AsyncGeneration(old_identity)
    guard = AsyncResultGuard(generation)
    effects = []

    async def preparation():
        generation.advance(new_identity)

    async def scenario():
        await guard.prepare_and_apply(
            old_identity,
            preparation,
            lambda: effects.append("late"),
        )

    with pytest.raises(ResourceRejection) as caught:
        asyncio.run(scenario())
    assert caught.value.code == "STALE_ASYNC_RESULT"
    assert effects == []


def test_async_result_guard_cancels_a_task_returning_effect_before_rejection():
    identity = current_identity()
    guard = AsyncResultGuard(identity)
    effects = []

    async def scenario():
        async def scheduled_effect():
            effects.append("scheduled")

        def task_returning_effect():
            return asyncio.create_task(scheduled_effect())

        with pytest.raises(ResourceRejection) as caught:
            guard.apply(identity, task_returning_effect)
        assert caught.value.code == "ASYNC_EFFECT_UNSUPPORTED"
        await asyncio.sleep(0)
        await asyncio.sleep(0)

    asyncio.run(scenario())
    assert effects == []


@pytest.mark.parametrize("identity", [None, True, "identity", (WORLD_ID, RUN_ID, EPOCH_ID)])
def test_async_result_guard_rejects_invalid_identity_containers(identity):
    with pytest.raises(ValueError):
        AsyncResultGuard(identity)

    guard = AsyncResultGuard(current_identity())
    with pytest.raises(ValueError):
        guard.require_current(identity)
    with pytest.raises(ValueError):
        guard.apply(identity, lambda: "must-not-run")
