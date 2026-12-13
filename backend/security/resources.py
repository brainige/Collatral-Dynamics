"""Thread-safe resource budgets and fail-closed commit boundaries."""

from __future__ import annotations

import asyncio
import inspect
import re
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, TypeVar

MAX_APPLICATION_JOBS = 4
MAX_SESSION_JOBS = 2
MAX_TEMPORARY_OPERATION_BYTES = 2 * 1024**3
MAX_TEMPORARY_TOTAL_BYTES = 4 * 1024**3
MINIMUM_FREE_BYTES = 1024**3

_SAFE_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_Result = TypeVar("_Result")


def _limit(value: object, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise ValueError("Resource limit must be a positive integer within its approved maximum")
    return value


def _session_id(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("Session identifier must be a non-empty string")
    return value


def _operation_id(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("Operation identifier must be a non-empty string")
    return value


def _byte_count(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError("Byte count must be a positive integer")
    return value


def _reject_awaitable(value: Any) -> None:
    """Cancel or close an unsupported asynchronous result before rejecting it."""
    if isinstance(value, asyncio.Future):
        value.cancel()
    elif inspect.iscoroutine(value):
        value.close()
    raise ResourceRejection(409, "ASYNC_EFFECT_UNSUPPORTED")


class ResourceRejection(ValueError):
    """A fixed public status/code pair with no request or resource details."""

    def __init__(self, status: int, code: str) -> None:
        if isinstance(status, bool) or not isinstance(status, int) or not 400 <= status <= 599:
            raise ValueError("Rejection status must be an HTTP error status")
        if not isinstance(code, str) or _SAFE_CODE.fullmatch(code) is None:
            raise ValueError("Rejection code must be a stable uppercase code")
        super().__init__(code)
        self.status = status
        self.code = code
        self.retryable = status in {408, 429, 503}


class JobLease:
    """One application and per-session job reservation."""

    __slots__ = ("_budget", "_released", "_session_id")

    def __init__(self, budget: JobBudget, session_id: str) -> None:
        self._budget = budget
        self._session_id = session_id
        self._released = False

    @property
    def released(self) -> bool:
        with self._budget._lock:
            return self._released

    def release(self) -> None:
        """Return capacity exactly once; repeated calls have no effect."""
        self._budget._release(self)

    def __enter__(self) -> JobLease:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.release()

    async def __aenter__(self) -> JobLease:
        return self

    async def __aexit__(self, exc_type, exc_value, traceback) -> None:
        self.release()


class JobBudget:
    """Exact, non-waiting application-wide and per-session job admission."""

    def __init__(
        self,
        application_limit: int = MAX_APPLICATION_JOBS,
        per_session_limit: int = MAX_SESSION_JOBS,
    ) -> None:
        self._application_limit = _limit(application_limit, MAX_APPLICATION_JOBS)
        self._per_session_limit = _limit(per_session_limit, MAX_SESSION_JOBS)
        self._lock = threading.RLock()
        self._leases: set[JobLease] = set()
        self._by_session: dict[str, int] = {}

    @property
    def application_limit(self) -> int:
        return self._application_limit

    @property
    def per_session_limit(self) -> int:
        return self._per_session_limit

    @property
    def active_total(self) -> int:
        with self._lock:
            return len(self._leases)

    def active_for(self, session_id: str) -> int:
        session_id = _session_id(session_id)
        with self._lock:
            return self._by_session.get(session_id, 0)

    def acquire(self, session_id: str) -> JobLease:
        """Acquire both limits atomically or raise a retryable safe rejection."""
        session_id = _session_id(session_id)
        with self._lock:
            if self._by_session.get(session_id, 0) >= self.per_session_limit:
                raise ResourceRejection(429, "SESSION_JOB_LIMIT_REACHED")
            if len(self._leases) >= self.application_limit:
                raise ResourceRejection(429, "APPLICATION_JOB_LIMIT_REACHED")
            lease = JobLease(self, session_id)
            self._leases.add(lease)
            self._by_session[session_id] = self._by_session.get(session_id, 0) + 1
            return lease

    def _release(self, lease: JobLease) -> None:
        with self._lock:
            if lease._released:
                return
            if lease not in self._leases:
                raise RuntimeError("Job lease is not active")
            count = self._by_session.get(lease._session_id, 0)
            if count < 1:
                raise RuntimeError("Job lease accounting is inconsistent")
            remaining = count - 1
            if remaining:
                self._by_session[lease._session_id] = remaining
            else:
                del self._by_session[lease._session_id]
            self._leases.remove(lease)
            lease._released = True


class TemporaryBudget:
    """Account actual temporary bytes; all filesystem measurements are injected."""

    def __init__(
        self,
        space_measurement: Callable[[], tuple[int, int]],
        *,
        per_operation_limit: int = MAX_TEMPORARY_OPERATION_BYTES,
        total_limit: int = MAX_TEMPORARY_TOTAL_BYTES,
    ) -> None:
        if not callable(space_measurement):
            raise ValueError("A free-space measurement callable is required")
        self._per_operation_limit = _limit(per_operation_limit, MAX_TEMPORARY_OPERATION_BYTES)
        self._total_limit = _limit(total_limit, MAX_TEMPORARY_TOTAL_BYTES)
        if self._per_operation_limit > self._total_limit:
            raise ValueError("Per-operation limit cannot exceed the total limit")
        self._space_measurement = space_measurement
        self._lock = threading.RLock()
        self._by_operation: dict[str, int] = {}
        self._total_used = 0

    @property
    def per_operation_limit(self) -> int:
        return self._per_operation_limit

    @property
    def total_limit(self) -> int:
        return self._total_limit

    @property
    def total_used(self) -> int:
        with self._lock:
            return self._total_used

    def used_by(self, operation_id: str) -> int:
        operation_id = _operation_id(operation_id)
        with self._lock:
            return self._by_operation.get(operation_id, 0)

    def _measure_free_space(self) -> tuple[int, int]:
        try:
            total, free = self._space_measurement()
        except TypeError, ValueError:
            raise ValueError("Free-space measurement must return total and free bytes") from None
        except OSError:
            raise ResourceRejection(507, "INSUFFICIENT_DISK_SPACE") from None
        for value in (total, free):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError("Free-space measurements must be integers")
        if total < 1 or free < 0 or free > total:
            raise ValueError("Free-space measurements are outside their valid range")
        return total, free

    def rebind(self, space_measurement: Callable[[], tuple[int, int]]) -> None:
        """Atomically bind the current root while preserving charges and limits."""
        if not callable(space_measurement):
            raise ValueError("Free-space measurement must be callable")
        with self._lock:
            self._space_measurement = space_measurement

    def check_free_space(self, byte_count: int = 0) -> None:
        """Keep the required free threshold after the proposed new bytes."""
        if isinstance(byte_count, bool) or not isinstance(byte_count, int) or byte_count < 0:
            raise ValueError("Free-space charge must be a non-negative integer")
        total, free = self._measure_free_space()
        required = max((total + 9) // 10, MINIMUM_FREE_BYTES)
        if free - byte_count < required:
            raise ResourceRejection(507, "INSUFFICIENT_DISK_SPACE")

    def charge(self, operation_id: str, byte_count: int) -> None:
        """Charge exact bytes atomically, leaving all counters unchanged on failure."""
        operation_id = _operation_id(operation_id)
        byte_count = _byte_count(byte_count)
        with self._lock:
            operation_used = self._by_operation.get(operation_id, 0)
            if operation_used + byte_count > self.per_operation_limit:
                raise ResourceRejection(429, "TEMPORARY_OPERATION_LIMIT_EXCEEDED")
            if self._total_used + byte_count > self.total_limit:
                raise ResourceRejection(429, "TEMPORARY_TOTAL_LIMIT_EXCEEDED")
            self.check_free_space(byte_count)
            self._by_operation[operation_id] = operation_used + byte_count
            self._total_used += byte_count

    def release(self, operation_id: str, byte_count: int) -> None:
        """Release only bytes held by this operation and never drive counts negative."""
        operation_id = _operation_id(operation_id)
        byte_count = _byte_count(byte_count)
        with self._lock:
            operation_used = self._by_operation.get(operation_id, 0)
            if byte_count > operation_used:
                raise ValueError("Cannot release more bytes than this operation holds")
            if byte_count > self._total_used:
                raise RuntimeError("Temporary byte accounting is inconsistent")
            remaining = operation_used - byte_count
            if remaining:
                self._by_operation[operation_id] = remaining
            else:
                del self._by_operation[operation_id]
            self._total_used -= byte_count


class PreCommitBarrier:
    """Permit one synchronous effect after final input and a last-moment guard."""

    def __init__(
        self,
        final_validated_input: Callable[[], bool],
        before_effect: Callable[[], None] | None = None,
    ) -> None:
        if not callable(final_validated_input):
            raise ValueError("A final-validated-input callable is required")
        if before_effect is not None and not callable(before_effect):
            raise ValueError("The pre-commit guard must be callable")
        self._final_validated_input = final_validated_input
        self._before_effect = before_effect
        self._lock = threading.RLock()
        self._committed = False

    @property
    def committed(self) -> bool:
        with self._lock:
            return self._committed

    def commit(self, effect: Callable[[], _Result]) -> _Result:
        """Claim and run one no-await effect under the same synchronized boundary."""
        if not callable(effect):
            raise ValueError("Commit effect must be callable")
        if inspect.iscoroutinefunction(effect):
            raise ResourceRejection(409, "ASYNC_EFFECT_UNSUPPORTED")
        with self._lock:
            if self._committed:
                raise ResourceRejection(409, "ALREADY_COMMITTED")
            try:
                complete = self._final_validated_input()
            except Exception:
                raise ResourceRejection(409, "INPUT_NOT_FINAL") from None
            if complete is not True:
                raise ResourceRejection(409, "INPUT_NOT_FINAL")
            if self._before_effect is not None:
                self._before_effect()
            self._committed = True
            result = effect()
            if inspect.isawaitable(result):
                _reject_awaitable(result)
            return result


@dataclass(frozen=True, slots=True)
class AsyncResultIdentity:
    """Immutable canonical UUIDv4 identity for one world/run/epoch generation."""

    world_id: str
    run_id: str
    epoch_id: str

    def __post_init__(self) -> None:
        for value in (self.world_id, self.run_id, self.epoch_id):
            if not isinstance(value, str):
                raise ValueError("Async result identity must use canonical UUIDv4 strings")
            try:
                parsed = uuid.UUID(value)
            except TypeError, ValueError, AttributeError:
                raise ValueError(
                    "Async result identity must use canonical UUIDv4 strings"
                ) from None
            if parsed.version != 4 or parsed.variant != uuid.RFC_4122 or str(parsed) != value:
                raise ValueError("Async result identity must use canonical UUIDv4 strings")


class AsyncGeneration:
    """Shared, synchronized identity for the current world/run/epoch generation."""

    def __init__(self, current: AsyncResultIdentity) -> None:
        if not isinstance(current, AsyncResultIdentity):
            raise ValueError("Current identity must be an AsyncResultIdentity")
        self._current = current
        self._lock = threading.RLock()

    @property
    def current(self) -> AsyncResultIdentity:
        with self._lock:
            return self._current

    def advance(self, current: AsyncResultIdentity) -> AsyncResultIdentity:
        if not isinstance(current, AsyncResultIdentity):
            raise ValueError("Current identity must be an AsyncResultIdentity")
        with self._lock:
            if current == self._current:
                raise ValueError("Generation advancement requires a new identity")
            self._current = current
            return current


class AsyncResultGuard:
    """Check shared generation immediately before a no-await effect."""

    def __init__(self, generation: AsyncGeneration | AsyncResultIdentity) -> None:
        if isinstance(generation, AsyncResultIdentity):
            generation = AsyncGeneration(generation)
        if not isinstance(generation, AsyncGeneration):
            raise ValueError("Result guard requires an AsyncGeneration")
        self._generation = generation

    @property
    def current(self) -> AsyncResultIdentity:
        return self._generation.current

    def require_current(self, identity: AsyncResultIdentity) -> AsyncResultIdentity:
        if not isinstance(identity, AsyncResultIdentity):
            raise ValueError("Result identity must be an AsyncResultIdentity")
        with self._generation._lock:
            if identity != self._generation._current:
                raise ResourceRejection(409, "STALE_ASYNC_RESULT")
            return identity

    def apply(self, identity: AsyncResultIdentity, effect: Callable[[], _Result]) -> _Result:
        """Run a synchronous effect while its generation cannot advance."""
        if not callable(effect):
            raise ValueError("Result effect must be callable")
        if inspect.iscoroutinefunction(effect):
            raise ResourceRejection(409, "ASYNC_EFFECT_UNSUPPORTED")
        if not isinstance(identity, AsyncResultIdentity):
            raise ValueError("Result identity must be an AsyncResultIdentity")
        with self._generation._lock:
            if identity != self._generation._current:
                raise ResourceRejection(409, "STALE_ASYNC_RESULT")
            result = effect()
            if inspect.isawaitable(result):
                _reject_awaitable(result)
            return result

    async def prepare_and_apply(
        self,
        identity: AsyncResultIdentity,
        preparation: Callable[[], Any],
        effect: Callable[[], _Result],
    ) -> _Result:
        """Await preparation, then revalidate generation before the final effect."""
        if not callable(preparation):
            raise ValueError("Result preparation must be callable")
        outcome = preparation()
        if inspect.isawaitable(outcome):
            await outcome
        return self.apply(identity, effect)
