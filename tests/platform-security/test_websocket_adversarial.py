import asyncio
import base64
import json
import logging
import struct
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from websockets.datastructures import Headers
from websockets.http11 import Request

from backend.security.launch import (
    LaunchPolicy,
    LocalTransportServer,
    SecurityConfigError,
    build_uvicorn_config,
)
from backend.security.middleware import RequestRejection
from backend.security.protocol import CRLF, CRLFCRLF
from backend.security.sessions import SessionPolicy, SessionStore
from backend.security.websocket import (
    ReadGrant,
    WebSocketGuard,
    WebSocketRejection,
    WebSocketSecurityContext,
)
from backend.security.websocket_protocol import GuardedWebSocketsProtocol

CANARY = "private-canary-C:/outside/token-value"
GRANT = ReadGrant(
    route_id="TEST_LIVE_STATE",
    resource_id="test-resource",
    world_id="00000000-0000-4000-8000-000000000001",
    run_id="00000000-0000-4000-8000-000000000002",
    epoch_id="00000000-0000-4000-8000-000000000003",
)


def live_event():
    return {
        "routeId": GRANT.route_id,
        "resourceId": GRANT.resource_id,
        "worldId": GRANT.world_id,
        "runId": GRANT.run_id,
        "epochId": GRANT.epoch_id,
        "payload": {"ok": True},
    }


def websocket_request(port, session_id, *, origin=None, query="", key=None, http_version="1.1"):
    selected_key = key or base64.b64encode(b"0123456789abcdef").decode("ascii")
    selected_origin = origin or f"http://127.0.0.1:{port}"
    lines = [
        f"GET /live{query} HTTP/{http_version}".encode(),
        f"Host: 127.0.0.1:{port}".encode(),
        b"Upgrade: websocket",
        b"Connection: Upgrade",
        f"Sec-WebSocket-Key: {selected_key}".encode(),
        b"Sec-WebSocket-Version: 13",
        f"Origin: {selected_origin}".encode(),
        b"Sec-Fetch-Site: same-origin",
        f"Cookie: __Host-collatral_session={session_id}".encode(),
        b"",
        b"",
    ]
    return CRLF.join(lines)


def masked_frame(opcode, payload=b""):
    mask = b"\x01\x02\x03\x04"
    length = len(payload)
    if length < 126:
        header = bytes([0x80 | opcode, 0x80 | length])
    else:
        header = bytes([0x80 | opcode, 0x80 | 126]) + struct.pack("!H", length)
    return header + mask + bytes(value ^ mask[index % 4] for index, value in enumerate(payload))


async def read_http_head(reader):
    raw = await asyncio.wait_for(reader.readuntil(CRLFCRLF), timeout=2)
    head = raw.partition(CRLFCRLF)[0]
    lines = head.split(CRLF)
    status = int(lines[0].split(b" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        name, value = line.split(b":", 1)
        headers[name.lower().decode()] = value.strip().decode()
    return status, headers, raw


async def read_frame(reader):
    first, second = await reader.readexactly(2)
    length = second & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    return first & 0x0F, await reader.readexactly(length)


async def ready(
    app,
    *,
    routes=None,
    store=None,
    origin=None,
    query="",
    key=None,
    http_version="1.1",
    tail=b"",
    policy=None,
):
    selected_store = store or SessionStore()
    issued = await selected_store.consume_bootstrap(selected_store.issue_bootstrap())
    selected_store.grant_read(issued.session_id, GRANT)
    selected_routes = {"/live": GRANT} if routes is None else routes
    context = WebSocketSecurityContext(selected_store, routes=selected_routes)
    server = LocalTransportServer(app, policy, websocket_context=context)
    await server.start()
    reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
    writer.write(
        websocket_request(
            server.port,
            issued.session_id,
            origin=origin,
            query=query,
            key=key,
            http_version=http_version,
        )
        + tail
    )
    await writer.drain()
    return selected_store, issued, context, server, reader, writer


async def close_resources(store, server, writer):
    writer.close()
    await writer.wait_closed()
    await server.stop()
    store.close()


def test_private_send_rechecks_authority_after_backpressure():
    async def scenario():
        send_started = asyncio.Event()
        allow_send = asyncio.Event()

        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await allow_send.wait()
            send_started.set()
            await send({"type": "websocket.send", "text": json.dumps(live_event())})

        store, issued, _context, server, reader, writer = await ready(app)
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            protocol = next(iter(server.server_state.connections))
            protocol.writable.clear()
            allow_send.set()
            await asyncio.wait_for(send_started.wait(), timeout=1)
            assert protocol._outbound_pending == 1
            await store.logout(issued.session_id)
            protocol.writable.set()
            assert await asyncio.wait_for(reader.read(), timeout=1) == b""
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_33_pending_outbound_messages_close_instead_of_growing_queue():
    async def scenario():
        release = asyncio.Event()
        started = asyncio.Event()

        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            started.set()
            await release.wait()
            message = {"type": "websocket.send", "text": json.dumps(live_event())}
            await asyncio.gather(*[send(message) for _ in range(33)])

        from backend.security.audit import SecurityAudit

        audit = SecurityAudit()
        store, _issued, context, server, reader, writer = await ready(app)
        context.audit = audit
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            protocol = next(iter(server.server_state.connections))
            protocol.writable.clear()
            await started.wait()
            release.set()
            for _ in range(100):
                if protocol._terminal:
                    break
                await asyncio.sleep(0.01)
            assert protocol._terminal
            assert any(
                record.fields["code"] == "CONNECTION_LIMIT_REACHED" for record in audit.records
            )
            protocol.writable.set()
            assert await asyncio.wait_for(reader.read(), timeout=1) == b""
            assert protocol._outbound_pending == 0
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_coalesced_control_frame_flood_emits_no_pong_flood():
    async def scenario():
        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await asyncio.sleep(1)

        store, _issued, _context, server, reader, writer = await ready(app)
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            writer.write(b"".join(masked_frame(9, b"x") for _ in range(40)))
            await writer.drain()
            assert await asyncio.wait_for(reader.read(), timeout=1) == b""
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


@pytest.mark.parametrize("field", ["routeId", "resourceId", "worldId", "runId", "epochId"])
def test_cross_identity_outbound_event_never_reaches_client(field):
    async def scenario():
        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            event = live_event()
            event[field] = (
                "00000000-0000-4000-8000-000000000099"
                if field.endswith("Id") and field != "resourceId"
                else "stale"
            )
            await send({"type": "websocket.send", "text": json.dumps(event)})

        store, _issued, _context, server, reader, writer = await ready(app)
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            assert await asyncio.wait_for(reader.read(), timeout=1) == b""
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_expiry_closes_passive_socket_and_traffic_does_not_extend_idle():
    class Clock:
        value = 100.0

        def __call__(self):
            return self.value

    async def scenario():
        clock = Clock()
        store = SessionStore(SessionPolicy(absolute_seconds=10, idle_seconds=0.2), clock=clock)

        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await asyncio.sleep(2)

        store, _issued, _context, server, reader, writer = await ready(app, store=store)
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            writer.write(masked_frame(9, b"still-not-activity"))
            await writer.drain()
            clock.value += 0.3
            assert await asyncio.wait_for(reader.read(), timeout=2) == b""
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_thread_driven_new_session_revocation_uses_captured_loop():
    async def scenario():
        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await asyncio.sleep(2)

        store, _issued, context, server, reader, writer = await ready(app)
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            await asyncio.to_thread(store.issue_bootstrap)
            assert await asyncio.wait_for(reader.read(), timeout=1) == b""
            assert context.registry.total_count == 0
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_duplicate_close_and_connection_loss_release_once():
    async def scenario():
        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await asyncio.sleep(2)

        store, _issued, context, server, reader, writer = await ready(app)
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            protocol = next(iter(server.server_state.connections))
            protocol.close()
            protocol.close()
            protocol.connection_lost(None)
            assert context.registry.total_count == 0
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_constructor_failure_releases_reservation_and_returns_safe_500(monkeypatch, caplog):
    caplog.set_level(logging.INFO)

    async def scenario():
        store = SessionStore()
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, GRANT)
        context = WebSocketSecurityContext(store, routes={"/live": GRANT})

        async def app(scope, receive, send):
            raise AssertionError("application must not run")

        def broken_protocol(**kwargs):
            raise RuntimeError(CANARY)

        monkeypatch.setattr(
            "backend.security.websocket_protocol.GuardedWebSocketsProtocol",
            broken_protocol,
        )
        server = LocalTransportServer(app, websocket_context=context)
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(websocket_request(server.port, issued.session_id))
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            assert raw.startswith(b"HTTP/1.1 500")
            assert CANARY.encode() not in raw
            assert context.registry.total_count == 0
            writer.close()
            await writer.wait_closed()
        finally:
            await server.stop()
            store.close()

    asyncio.run(scenario())
    assert CANARY not in caplog.text


@pytest.mark.parametrize("level", [logging.INFO, 5])
def test_query_canaries_stay_out_of_logs_and_response(level, caplog):
    caplog.set_level(level)

    async def scenario():
        effects = []

        async def app(scope, receive, send):
            effects.append("called")
            await receive()
            await send({"type": "websocket.accept"})
            return CANARY

        store = SessionStore()
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, GRANT)
        context = WebSocketSecurityContext(store, routes={"/live": GRANT})
        server = LocalTransportServer(app, websocket_context=context)
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            request = websocket_request(server.port, issued.session_id, query="?secret=" + CANARY)
            writer.write(request)
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            assert raw.startswith(b"HTTP/1.1 404")
            assert CANARY.encode() not in raw
            assert effects == []
            writer.close()
            await writer.wait_closed()
        finally:
            await server.stop()
            store.close()

    asyncio.run(scenario())
    assert CANARY not in caplog.text


def test_empty_production_route_allowlist_fails_closed():
    async def scenario():
        effects = []

        async def app(scope, receive, send):
            effects.append("called")

        store, _issued, _context, server, reader, writer = await ready(app, routes={})
        try:
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            assert raw.startswith(b"HTTP/1.1 404")
            assert effects == []
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_outbound_exact_256_kib_boundary_and_one_byte_over():
    async def scenario():
        store = SessionStore()
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, GRANT)
        context = WebSocketSecurityContext(store, routes={"/live": GRANT})
        reservation = context.registry.reserve()
        context.bind_session(reservation, issued.session_id, GRANT)
        guard = WebSocketGuard(lambda *_args: None, context)

        event = live_event()
        event["payload"] = {"text": ""}
        base_length = len(json.dumps(event, separators=(",", ":")).encode())
        event["payload"]["text"] = "x" * (256 * 1024 - base_length)
        exact = json.dumps(event, separators=(",", ":"))
        assert len(exact.encode()) == 256 * 1024
        validated = guard._validate_outbound(
            {"type": "websocket.send", "text": exact}, GRANT, reservation
        )
        assert validated["text"] == exact

        with pytest.raises(WebSocketRejection) as caught:
            guard._validate_outbound(
                {"type": "websocket.send", "text": exact + "x"}, GRANT, reservation
            )
        assert caught.value.code == "BODY_TOO_LARGE"
        reservation.release()
        store.close()

    asyncio.run(scenario())


def test_trace_enabled_before_config_load_cannot_install_message_logger():
    previous = logging.getLogger("uvicorn.error").level
    logging.getLogger("uvicorn.error").setLevel(5)
    try:
        config = build_uvicorn_config(lambda *_args: None)
    finally:
        logging.getLogger("uvicorn.error").setLevel(previous)
    current = config.loaded_app
    while current is not None:
        assert current.__class__.__name__ != "MessageLoggerMiddleware"
        current = vars(current).get("app")


def test_first_new_ping_after_acceptance_gets_pong():
    async def scenario():
        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await asyncio.sleep(0.2)

        store, _issued, _context, server, reader, writer = await ready(app)
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            writer.write(masked_frame(9, b"first"))
            await writer.drain()
            opcode, payload = await asyncio.wait_for(read_frame(reader), timeout=1)
            assert (opcode, payload) == (10, b"first")
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_invalid_handshake_has_no_application_effects():
    async def scenario():
        effects = []

        async def app(scope, receive, send):
            effects.append("connect")
            await receive()
            await send({"type": "websocket.accept"})

        invalid_key = base64.b64encode(b"canary").decode("ascii")
        store, _issued, context, server, reader, writer = await ready(app, key=invalid_key)
        try:
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            assert raw.startswith(b"HTTP/1.1 400")
            assert effects == []
            assert context.registry.total_count == 0
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_second_receive_settles_after_logout():
    async def scenario():
        waiting = asyncio.Event()
        finished = asyncio.Event()

        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            waiting.set()
            message = await receive()
            assert message["type"] == "websocket.disconnect"
            finished.set()

        store, issued, _context, server, reader, writer = await ready(app)
        protocol = None
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            protocol = next(iter(server.server_state.connections))
            await waiting.wait()
            await store.logout(issued.session_id)
            await asyncio.wait_for(finished.wait(), timeout=1)
        finally:
            if protocol is not None and not finished.is_set():
                protocol.asgi_task.cancel()
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_second_receive_settles_after_abrupt_disconnect():
    async def scenario():
        waiting = asyncio.Event()
        finished = asyncio.Event()

        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            waiting.set()
            message = await receive()
            assert message["type"] == "websocket.disconnect"
            finished.set()

        store, _issued, _context, server, reader, writer = await ready(app)
        protocol = None
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            protocol = next(iter(server.server_state.connections))
            await waiting.wait()
            writer.transport.abort()
            await asyncio.wait_for(finished.wait(), timeout=1)
        finally:
            if protocol is not None and not finished.is_set():
                protocol.asgi_task.cancel()
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_parser_output_when_transport_is_paused_closes_without_pong():
    async def scenario():
        pending = asyncio.Event()

        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await pending.wait()

        store, _issued, context, server, reader, writer = await ready(app)
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            protocol = next(iter(server.server_state.connections))
            protocol.writable.clear()
            writer.write(masked_frame(9, b"paused"))
            await writer.drain()
            for _ in range(100):
                if protocol._terminal:
                    break
                await asyncio.sleep(0.01)
            assert protocol._terminal
            assert context.registry.total_count == 0
            assert await asyncio.wait_for(reader.read(), timeout=1) == b""
        finally:
            pending.set()
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_rejection_metadata_is_normalised_to_safe_allowlist():
    async def scenario():
        async def app(scope, receive, send):
            await receive()
            raise RequestRejection(200, "PRIVATE_TOKEN")

        store, _issued, _context, server, reader, writer = await ready(app)
        try:
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            assert raw.startswith(b"HTTP/1.1 500")
            assert b"PRIVATE_TOKEN" not in raw
            assert b"INTERNAL_ERROR" in raw
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_foreign_origin_unknown_route_is_origin_rejected_before_404():
    async def scenario():
        effects = []

        async def app(scope, receive, send):
            effects.append("called")

        store, _issued, _context, server, reader, writer = await ready(
            app,
            routes={},
            origin="http://evil.example",
        )
        try:
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            assert raw.startswith(b"HTTP/1.1 403")
            assert effects == []
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_http_10_upgrade_is_rejected_and_releases_reservation():
    async def scenario():
        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await asyncio.sleep(1)

        store, _issued, context, server, reader, writer = await ready(app, http_version="1.0")
        try:
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            assert raw.startswith(b"HTTP/1.1 400")
            assert context.registry.total_count == 0
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_coalesced_masked_crlf_bytes_do_not_break_head_validation():
    async def scenario():
        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await asyncio.sleep(0.2)

        store, _issued, _context, server, reader, writer = await ready(
            app,
            tail=masked_frame(9, b"\x0b\x00"),
        )
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            opcode, payload = await asyncio.wait_for(read_frame(reader), timeout=1)
            assert (opcode, payload) == (10, b"\x0b\x00")
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_preaccept_expiry_closes_before_handshake_deadline():
    class Clock:
        value = 100.0

        def __call__(self):
            return self.value

    async def scenario():
        clock = Clock()
        store = SessionStore(SessionPolicy(absolute_seconds=10, idle_seconds=0.2), clock=clock)
        pending = asyncio.Event()
        allow_accept = asyncio.Event()

        async def app(scope, receive, send):
            await receive()
            pending.set()
            await allow_accept.wait()
            await send({"type": "websocket.accept"})

        store, _issued, context, server, reader, writer = await ready(app, store=store)
        try:
            await asyncio.wait_for(pending.wait(), timeout=1)
            clock.value += 0.3
            assert await asyncio.wait_for(reader.read(), timeout=1) == b""
            assert context.registry.total_count == 0
        finally:
            allow_accept.set()
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_closed_loop_revocation_scheduling_releases_all_reservations():
    async def scenario():
        store = SessionStore()
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, GRANT)
        context = WebSocketSecurityContext(store, routes={"/live": GRANT})
        loop = asyncio.new_event_loop()
        loop.close()
        context.bind_loop(loop)
        first = context.registry.reserve()
        second = context.registry.reserve()
        context.bind_session(first, issued.session_id, GRANT)
        context.bind_session(second, issued.session_id, GRANT)
        first.set_close_callback(lambda: None)
        second.set_close_callback(lambda: None)

        await store.logout(issued.session_id)
        assert context.registry.total_count == 0

    asyncio.run(scenario())


def test_expired_handshake_cannot_commit_101_after_blocking_application_work():
    async def scenario():
        async def app(scope, receive, send):
            await receive()
            time.sleep(0.08)
            await send({"type": "websocket.accept"})

        store, _issued, context, server, reader, writer = await ready(
            app,
            policy=LaunchPolicy(deadline_seconds=0.05),
        )
        try:
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            assert raw.startswith(b"HTTP/1.1 408")
            assert b"REQUEST_DEADLINE" in raw
            assert context.registry.total_count == 0
        finally:
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_stop_retains_unsettled_serve_task_and_can_retry_cleanup():
    async def scenario():
        release = asyncio.Event()

        async def resistant_serve_task():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await release.wait()

        server = LocalTransportServer(
            lambda *_args: None, LaunchPolicy(shutdown_grace_seconds=0.01)
        )
        serve_task = asyncio.create_task(resistant_serve_task())

        class FakeServer:
            def __init__(self):
                self.server_state = SimpleNamespace(tasks=set(), connections=set())

            def shutdown(self):
                serve_task.cancel()

        server.server = FakeServer()
        server.server_state = server.server.server_state
        server._serve_task = serve_task
        try:
            with pytest.raises(SecurityConfigError):
                await server.stop()
            assert server._serve_task is serve_task
            release.set()
            await server.stop()
            assert server._serve_task is None
        finally:
            release.set()
            if not serve_task.done():
                serve_task.cancel()

    asyncio.run(scenario())


def test_application_blocked_after_disconnect_is_cancelled_before_stop():
    async def scenario():
        disconnect_seen = asyncio.Event()
        blocked = asyncio.Event()

        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            message = await receive()
            assert message["type"] == "websocket.disconnect"
            disconnect_seen.set()
            await blocked.wait()

        store, issued, _context, server, reader, writer = await ready(app)
        protocol = None
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            protocol = next(iter(server.server_state.connections))
            await store.logout(issued.session_id)
            await asyncio.wait_for(disconnect_seen.wait(), timeout=1)
            await asyncio.wait_for(
                asyncio.gather(protocol.asgi_task, return_exceptions=True), timeout=1
            )
            assert protocol.asgi_task.cancelled()
        finally:
            blocked.set()
            if protocol is not None and not protocol.asgi_task.done():
                protocol.asgi_task.cancel()
            await close_resources(store, server, writer)

    asyncio.run(scenario())


def test_pre_dispatch_deadline_rejects_before_application_or_task_creation():
    async def scenario():
        effects = []

        async def app(scope, receive, send):
            effects.append("called")

        store = SessionStore()
        context = WebSocketSecurityContext(store, routes={"/live": GRANT})
        reservation = context.registry.reserve()
        config = build_uvicorn_config(app, websocket_context=context)
        server_state = SimpleNamespace(connections=set(), tasks=set(), default_headers=[])
        protocol = GuardedWebSocketsProtocol(config, server_state, {}, reservation=reservation)
        transport = Mock()
        transport.is_closing.return_value = False
        transport.get_extra_info.side_effect = lambda name: {
            "sockname": ("127.0.0.1", 12345),
            "peername": ("127.0.0.1", 54321),
            "ssl_object": None,
            "socket": Mock(),
        }.get(name)
        protocol.connection_made(transport)
        protocol._handshake_deadline = protocol.loop.time() - 1
        request = Request(
            path="/live",
            headers=Headers(
                {
                    "Host": "127.0.0.1:12345",
                    "Upgrade": "websocket",
                    "Connection": "Upgrade",
                    "Sec-WebSocket-Key": "MDEyMzQ1Njc4OWFiY2RlZg==",
                    "Sec-WebSocket-Version": "13",
                }
            ),
        )

        protocol.handle_connect(request)

        writes = b"".join(call.args[0] for call in transport.write.call_args_list)
        assert writes.startswith(b"HTTP/1.1 408")
        assert b"REQUEST_DEADLINE" in writes
        assert effects == []
        assert server_state.tasks == set()
        assert context.registry.total_count == 0
        protocol.close()
        store.close()

    asyncio.run(scenario())


def test_final_write_authority_runs_before_gated_revocation_callback():
    async def scenario():
        allow_send = asyncio.Event()
        pending = asyncio.Event()

        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await allow_send.wait()
            pending.set()
            await send({"type": "websocket.send", "text": json.dumps(live_event())})

        store, issued, context, server, reader, writer = await ready(app)
        scheduled = []

        def hold_callback(callback):
            scheduled.append(callback)
            return True

        context.schedule = hold_callback
        protocol = None
        try:
            status, _, _ = await read_http_head(reader)
            assert status == 101
            protocol = next(iter(server.server_state.connections))
            protocol.writable.clear()
            allow_send.set()
            await pending.wait()
            assert protocol._outbound_pending == 1
            await store.logout(issued.session_id)
            assert len(scheduled) == 1
            assert not protocol._terminal
            protocol.writable.set()
            assert await asyncio.wait_for(reader.read(), timeout=1) == b""
        finally:
            for callback in scheduled:
                callback()
            if protocol is not None:
                protocol.writable.set()
            await close_resources(store, server, writer)

    asyncio.run(scenario())
