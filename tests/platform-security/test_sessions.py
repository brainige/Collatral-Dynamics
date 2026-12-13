import asyncio
import hashlib
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from backend.security.middleware import RequestRejection
from backend.security.sessions import SessionPolicy, SessionStore


class FakeClock:
    def __init__(self):
        self.value = 100.0

    def __call__(self):
        return self.value


def run(coroutine):
    return asyncio.run(coroutine)


def test_bootstrap_creates_complete_session_without_storing_raw_session_id():
    store = SessionStore()
    token = store.issue_bootstrap()

    issued = run(store.consume_bootstrap(token))

    assert len(issued.session_id) == 43
    assert len(issued.csrf_token) == 43
    assert issued.cookie_max_age == 43_200
    assert store.session_count == 1
    assert token not in repr(store)
    assert issued.session_id not in repr(store)
    assert issued.csrf_token not in repr(store)
    assert issued.session_id not in repr(issued)
    assert issued.csrf_token not in repr(issued)
    authorised = run(store.authenticate(issued.session_id))
    assert authorised.csrf_token not in repr(authorised)
    assert authorised.csrf_token == issued.csrf_token
    expected_hash = hashlib.sha256(issued.session_id.encode("ascii")).digest()
    assert authorised.session_hash == expected_hash
    assert len(authorised.session_hash) == 32


def test_bootstrap_replay_fails_after_a_lost_response():
    store = SessionStore()
    token = store.issue_bootstrap()
    run(store.consume_bootstrap(token))

    with pytest.raises(RequestRejection) as caught:
        run(store.consume_bootstrap(token))

    assert caught.value.code == "SESSION_REQUIRED"
    assert store.session_count == 1


def test_concurrent_bootstrap_creates_exactly_one_session():
    store = SessionStore()
    token = store.issue_bootstrap()
    barrier = Barrier(2)

    def consume():
        barrier.wait(timeout=5)
        return run(store.consume_bootstrap(token))

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(consume) for _ in range(2)]
        results = []
        for future in futures:
            try:
                results.append(future.result(timeout=10))
            except RequestRejection as rejection:
                results.append(rejection)

    assert sum(not isinstance(result, BaseException) for result in results) == 1
    assert sum(isinstance(result, RequestRejection) for result in results) == 1
    assert store.session_count == 1


def test_new_session_action_revokes_the_previous_session_and_bootstrap():
    store = SessionStore()
    first_bootstrap = store.issue_bootstrap()
    first = run(store.consume_bootstrap(first_bootstrap))

    second_bootstrap = store.issue_bootstrap()

    with pytest.raises(RequestRejection):
        run(store.authenticate(first.session_id))
    with pytest.raises(RequestRejection):
        run(store.consume_bootstrap(first_bootstrap))
    second = run(store.consume_bootstrap(second_bootstrap))
    assert second.session_id != first.session_id
    assert second.csrf_token != first.csrf_token
    assert store.session_count == 1


def test_expired_bootstrap_cannot_create_a_session():
    clock = FakeClock()
    store = SessionStore(SessionPolicy(bootstrap_seconds=2), clock=clock)
    token = store.issue_bootstrap()
    clock.value += 2

    with pytest.raises(RequestRejection) as caught:
        run(store.consume_bootstrap(token))

    assert caught.value.code == "SESSION_EXPIRED"
    assert store.session_count == 0


def test_five_failures_lock_bootstrap_until_process_restart():
    clock = FakeClock()
    store = SessionStore(SessionPolicy(failure_limit=5, failure_window=60), clock=clock)
    store.issue_bootstrap()

    for _ in range(5):
        with pytest.raises(RequestRejection):
            run(store.consume_bootstrap("invalid"))

    with pytest.raises(RequestRejection) as caught:
        store.issue_bootstrap()
    assert caught.value.code == "BOOTSTRAP_LOCKED"

    clock.value += 61
    with pytest.raises(RequestRejection) as caught:
        run(store.consume_bootstrap("invalid"))
    assert caught.value.code == "BOOTSTRAP_LOCKED"

    restarted = SessionStore(clock=clock)
    bootstrap_value = restarted.issue_bootstrap()
    assert run(restarted.consume_bootstrap(bootstrap_value)).session_id


def test_failure_window_resets_before_the_failure_limit():
    clock = FakeClock()
    store = SessionStore(SessionPolicy(failure_limit=2, failure_window=10), clock=clock)
    store.issue_bootstrap()
    with pytest.raises(RequestRejection):
        run(store.consume_bootstrap("invalid"))
    clock.value += 11
    with pytest.raises(RequestRejection):
        run(store.consume_bootstrap("invalid"))

    token = store.issue_bootstrap()
    assert run(store.consume_bootstrap(token)).session_id


def test_safe_reads_do_not_extend_idle_or_absolute_lifetime():
    clock = FakeClock()
    store = SessionStore(SessionPolicy(absolute_seconds=10, idle_seconds=5), clock=clock)
    issued = run(store.consume_bootstrap(store.issue_bootstrap()))

    clock.value += 3
    run(store.authenticate(issued.session_id))
    clock.value += 1
    run(store.authenticate(issued.session_id, mutation=True))
    clock.value += 4
    run(store.authenticate(issued.session_id))

    clock.value += 3
    with pytest.raises(RequestRejection) as caught:
        run(store.authenticate(issued.session_id))
    assert caught.value.code == "SESSION_EXPIRED"


def test_absolute_expiry_still_applies_after_recent_mutation():
    clock = FakeClock()
    store = SessionStore(SessionPolicy(absolute_seconds=10, idle_seconds=20), clock=clock)
    issued = run(store.consume_bootstrap(store.issue_bootstrap()))

    clock.value += 9
    run(store.authenticate(issued.session_id, mutation=True))
    clock.value += 1
    with pytest.raises(RequestRejection) as caught:
        run(store.authenticate(issued.session_id, mutation=True))
    assert caught.value.code == "SESSION_EXPIRED"


def test_logout_and_restart_invalidate_old_cookie():
    store = SessionStore()
    issued = run(store.consume_bootstrap(store.issue_bootstrap()))
    run(store.logout(issued.session_id))
    with pytest.raises(RequestRejection):
        run(store.authenticate(issued.session_id))

    restarted = SessionStore()
    restarted.issue_bootstrap()
    with pytest.raises(RequestRejection):
        run(restarted.authenticate(issued.session_id))


def test_close_revokes_sessions_and_prevents_new_links():
    store = SessionStore()
    issued = run(store.consume_bootstrap(store.issue_bootstrap()))
    store.close()

    with pytest.raises(RequestRejection):
        run(store.authenticate(issued.session_id))
    with pytest.raises(RequestRejection):
        store.issue_bootstrap()
