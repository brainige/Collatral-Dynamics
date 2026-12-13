import asyncio
import hashlib
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from backend.security.launch import (
    EXPECTED_H11_VERSION,
    EXPECTED_UVICORN_VERSION,
    EXPECTED_WEBSOCKETS_VERSION,
    LaunchPolicy,
    SecurityConfigError,
    build_uvicorn_config,
    verify_runtime_compatibility,
)
from backend.security.sessions import SessionStore
from backend.security.websocket import (
    ConnectionLimitError,
    ReadGrant,
    WebSocketSecurityContext,
)

ROUTE_ID = "TEST_LIVE_STATE"
RESOURCE_ID = "test-resource"
WORLD_ID = "00000000-0000-4000-8000-000000000001"
RUN_ID = "00000000-0000-4000-8000-000000000002"
EPOCH_ID = "00000000-0000-4000-8000-000000000003"


async def dummy_app(scope, receive, send):
    return None


def read_grant():
    return ReadGrant(
        route_id=ROUTE_ID,
        resource_id=RESOURCE_ID,
        world_id=WORLD_ID,
        run_id=RUN_ID,
        epoch_id=EPOCH_ID,
    )


def session_hash(session_id):
    return hashlib.sha256(session_id.encode("ascii")).digest()


def test_websockets_version_is_pinned_before_protocol_loading():
    verify_runtime_compatibility(
        EXPECTED_UVICORN_VERSION,
        EXPECTED_H11_VERSION,
        EXPECTED_WEBSOCKETS_VERSION,
    )
    with pytest.raises(SecurityConfigError) as caught:
        verify_runtime_compatibility(
            EXPECTED_UVICORN_VERSION,
            EXPECTED_H11_VERSION,
            "17.3",
        )
    assert caught.value.code == "SECURITY_CONFIG_UNSUPPORTED"


def test_websocket_configuration_uses_guarded_protocol_and_bounded_profile():
    config = build_uvicorn_config(dummy_app, LaunchPolicy())
    assert config.ws.__name__ == "GuardedWebSocketsProtocol"
    assert config.ws_max_size == 256 * 1024
    assert config.ws_max_queue == 32
    assert config.ws_per_message_deflate is False


def test_reservation_release_is_exactly_once_and_capacity_can_be_retried():
    store = SessionStore()
    context = WebSocketSecurityContext(store)
    first = context.registry.reserve()
    assert context.registry.total_count == 1
    first.release()
    first.release()
    assert context.registry.total_count == 0
    second = context.registry.reserve()
    second.release()
    assert context.registry.total_count == 0


def test_global_and_per_session_connection_limits_fail_closed():
    store = SessionStore()
    context = WebSocketSecurityContext(store)
    reservations = [context.registry.reserve() for _ in range(16)]
    with pytest.raises(ConnectionLimitError) as caught:
        context.registry.reserve()
    assert caught.value.code == "CONNECTION_LIMIT_REACHED"
    for reservation in reservations:
        reservation.release()

    issued = asyncio.run(store.consume_bootstrap(store.issue_bootstrap()))
    store.grant_read(issued.session_id, read_grant())
    first = context.registry.reserve()
    second = context.registry.reserve()
    context.bind_session(first, issued.session_id, read_grant())
    context.bind_session(second, issued.session_id, read_grant())
    third = context.registry.reserve()
    with pytest.raises(ConnectionLimitError) as caught:
        context.bind_session(third, issued.session_id, read_grant())
    assert caught.value.code == "CONNECTION_LIMIT_REACHED"
    third.release()
    assert context.registry.total_count == 2
    first.release()
    second.release()


def test_read_grant_and_write_authority_follow_one_active_session():
    store = SessionStore()
    context = WebSocketSecurityContext(store)
    first = asyncio.run(store.consume_bootstrap(store.issue_bootstrap()))
    store.grant_read(first.session_id, read_grant())
    reservation = context.registry.reserve()
    context.bind_session(reservation, first.session_id, read_grant())
    assert context.is_authorised(reservation)

    store.revoke_read(first.session_id, read_grant())
    assert not context.is_authorised(reservation)
    reservation.release()

    store.issue_bootstrap()
    assert store.session_count == 0
    second = asyncio.run(store.consume_bootstrap(store.issue_bootstrap()))
    assert second.session_id != first.session_id
    assert session_hash(second.session_id) != session_hash(first.session_id)


def test_logout_notifies_bound_socket_through_captured_loop():
    async def scenario():
        store = SessionStore()
        context = WebSocketSecurityContext(store)
        context.bind_loop(asyncio.get_running_loop())
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, read_grant())
        reservation = context.registry.reserve()
        context.bind_session(reservation, issued.session_id, read_grant())
        closed = []
        reservation.set_close_callback(lambda: closed.append("closed"))

        await store.logout(issued.session_id)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        assert closed == ["closed"]
        assert not context.is_authorised(reservation)
        reservation.release()
        assert context.registry.total_count == 0

    asyncio.run(scenario())


def test_concurrent_global_reservations_never_exceed_sixteen():
    context = WebSocketSecurityContext(SessionStore())
    barrier = Barrier(17)

    def reserve():
        barrier.wait(timeout=5)
        try:
            return context.registry.reserve()
        except ConnectionLimitError:
            return None

    with ThreadPoolExecutor(max_workers=17) as executor:
        results = [
            future.result(timeout=10) for future in [executor.submit(reserve) for _ in range(17)]
        ]

    accepted = [reservation for reservation in results if reservation is not None]
    assert len(accepted) == 16
    assert results.count(None) == 1
    assert context.registry.total_count == 16
    for reservation in accepted:
        reservation.release()
    assert context.registry.total_count == 0


def test_concurrent_per_session_binds_never_exceed_two():
    store = SessionStore()
    context = WebSocketSecurityContext(store)
    issued = asyncio.run(store.consume_bootstrap(store.issue_bootstrap()))
    store.grant_read(issued.session_id, read_grant())
    reservations = [context.registry.reserve() for _ in range(3)]
    barrier = Barrier(3)

    def bind(reservation):
        barrier.wait(timeout=5)
        try:
            context.bind_session(reservation, issued.session_id, read_grant())
            return True
        except ConnectionLimitError:
            return False

    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = [executor.submit(bind, reservation) for reservation in reservations]
        results = [future.result(timeout=10) for future in futures]

    assert results.count(True) == 2
    assert results.count(False) == 1
    assert context.registry.total_count == 3
    for reservation in reservations:
        reservation.release()
    assert context.registry.total_count == 0
    store.close()


def test_write_and_logout_race_never_allows_post_revocation_write():
    for _ in range(20):
        store = SessionStore()
        context = WebSocketSecurityContext(store)
        issued = asyncio.run(store.consume_bootstrap(store.issue_bootstrap()))
        store.grant_read(issued.session_id, read_grant())
        reservation = context.registry.reserve()
        context.bind_session(reservation, issued.session_id, read_grant())
        barrier = Barrier(2)
        events = []

        def write(barrier=barrier, context=context, reservation=reservation, events=events):
            barrier.wait(timeout=5)
            return context.authorise_write(reservation, lambda: events.append("write"))

        def logout(barrier=barrier, store=store, issued=issued, events=events):
            barrier.wait(timeout=5)
            asyncio.run(store.logout(issued.session_id))
            events.append("logout")

        with ThreadPoolExecutor(max_workers=2) as executor:
            write_future = executor.submit(write)
            logout_future = executor.submit(logout)
            logout_future.result(timeout=10)
            write_future.result(timeout=10)

        assert events != ["logout", "write"]
        reservation.release()
        store.close()
