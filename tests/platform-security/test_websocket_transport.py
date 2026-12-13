import asyncio
import base64
import json
import logging
import struct

import pytest

from backend.security.launch import LocalTransportServer
from backend.security.protocol import CRLF, CRLFCRLF
from backend.security.sessions import SessionStore
from backend.security.websocket import ReadGrant, WebSocketSecurityContext

CANARY = "private-canary-C:/outside/token-value"
GRANT = ReadGrant(
    route_id="TEST_LIVE_STATE",
    resource_id="test-resource",
    world_id="00000000-0000-4000-8000-000000000001",
    run_id="00000000-0000-4000-8000-000000000002",
    epoch_id="00000000-0000-4000-8000-000000000003",
)


def websocket_request(port, session_id, key=None, origin=None):
    selected_key = key or base64.b64encode(b"0123456789abcdef").decode("ascii")
    selected_origin = origin or f"http://127.0.0.1:{port}"
    lines = [
        b"GET /live HTTP/1.1",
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
    first = 0x80 | opcode
    length = len(payload)
    if length < 126:
        header = bytes([first, 0x80 | length])
    elif length < 65536:
        header = bytes([first, 0x80 | 126]) + struct.pack("!H", length)
    else:
        header = bytes([first, 0x80 | 127]) + struct.pack("!Q", length)
    masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
    return header + mask + masked


def declared_masked_frame(opcode, declared_length):
    return (
        bytes([0x80 | opcode, 0x80 | 127])
        + struct.pack("!Q", declared_length)
        + b"\x01\x02\x03\x04"
    )


def parse_http_head(raw):
    head = raw.partition(CRLFCRLF)[0]
    lines = head.split(CRLF)
    status = int(lines[0].split(b" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        name, value = line.split(b":", 1)
        headers[name.lower().decode()] = value.strip().decode()
    return status, headers


async def read_http_head(reader):
    raw = await asyncio.wait_for(reader.readuntil(CRLFCRLF), timeout=2)
    status, headers = parse_http_head(raw)
    return status, headers, raw


async def read_frame(reader):
    first, second = await reader.readexactly(2)
    opcode = first & 0x0F
    length = second & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    payload = await reader.readexactly(length)
    return opcode, payload


def assert_safe_101(status, headers):
    assert status == 101
    assert headers["upgrade"].lower() == "websocket"
    assert headers["connection"].lower() == "upgrade"
    assert headers["cache-control"] == "no-store"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert "sec-websocket-extensions" not in headers
    assert "sec-websocket-protocol" not in headers
    assert "set-cookie" not in headers
    assert "content-length" not in headers


def live_event():
    return {
        "routeId": GRANT.route_id,
        "resourceId": GRANT.resource_id,
        "worldId": GRANT.world_id,
        "runId": GRANT.run_id,
        "epochId": GRANT.epoch_id,
        "payload": {"ok": True},
    }


def test_real_valid_upgrade_uses_custom_guard_and_safe_private_send():
    from backend.security.audit import SecurityAudit

    audit = SecurityAudit()

    async def scenario():
        store = SessionStore()
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, GRANT)
        context = WebSocketSecurityContext(store, routes={"/live": GRANT}, audit=audit)
        effects = []

        async def app(scope, receive, send):
            effects.append(scope["type"])
            assert (await receive())["type"] == "websocket.connect"
            await send({"type": "websocket.accept"})
            await send({"type": "websocket.send", "text": json.dumps(live_event())})
            await send({"type": "websocket.close", "code": 1000})

        server = LocalTransportServer(app, websocket_context=context)
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(websocket_request(server.port, issued.session_id))
            await writer.drain()
            status, headers, raw = await read_http_head(reader)
            if status != 101:
                raw += await reader.read()
            assert status == 101, raw
            assert_safe_101(status, headers)
            assert CANARY not in raw.decode(errors="ignore")

            opcode, payload = await read_frame(reader)
            assert opcode == 1
            assert json.loads(payload) == live_event()
            close_opcode, _ = await read_frame(reader)
            assert close_opcode == 8
            assert effects == ["websocket"]
            writer.close()
            await writer.wait_closed()
        finally:
            await server.stop()
            store.close()

    asyncio.run(scenario())


def test_guard_admission_cannot_release_ping_before_acceptance():
    async def scenario():
        store = SessionStore()
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, GRANT)
        context = WebSocketSecurityContext(store, routes={"/live": GRANT})
        admitted = asyncio.Event()
        allow_accept = asyncio.Event()

        async def app(scope, receive, send):
            assert (await receive())["type"] == "websocket.connect"
            admitted.set()
            await allow_accept.wait()
            await send({"type": "websocket.accept"})
            await asyncio.sleep(0.1)
            await send({"type": "websocket.close", "code": 1000})

        server = LocalTransportServer(app, websocket_context=context)
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(
                websocket_request(server.port, issued.session_id) + masked_frame(9, b"alive")
            )
            await writer.drain()
            await asyncio.wait_for(admitted.wait(), timeout=1)
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(reader.read(64), timeout=0.05)

            allow_accept.set()
            status, headers, _ = await read_http_head(reader)
            assert_safe_101(status, headers)
            opcode, payload = await read_frame(reader)
            assert (opcode, payload) == (10, b"alive")
            writer.close()
            await writer.wait_closed()
        finally:
            await server.stop()
            store.close()

    asyncio.run(scenario())


def test_oversized_declared_data_frame_is_rejected_without_its_payload():
    async def scenario():
        store = SessionStore()
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, GRANT)
        context = WebSocketSecurityContext(store, routes={"/live": GRANT})

        async def app(scope, receive, send):
            assert (await receive())["type"] == "websocket.connect"
            await send({"type": "websocket.accept"})
            await asyncio.sleep(1)

        server = LocalTransportServer(app, websocket_context=context)
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(websocket_request(server.port, issued.session_id))
            await writer.drain()
            status, headers, _ = await read_http_head(reader)
            assert_safe_101(status, headers)

            writer.write(declared_masked_frame(2, 256 * 1024 + 1))
            await writer.drain()
            opcode, _ = await asyncio.wait_for(read_frame(reader), timeout=1)
            assert opcode == 8
            writer.close()
            await writer.wait_closed()
        finally:
            await server.stop()
            store.close()

    asyncio.run(scenario())


def test_invalid_handshake_error_is_finite_safe_and_canary_free():
    async def scenario():
        store = SessionStore()
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, GRANT)
        context = WebSocketSecurityContext(store, routes={"/live": GRANT})

        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})

        server = LocalTransportServer(app, websocket_context=context)
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            invalid_key = base64.b64encode(b"canary").decode("ascii")
            writer.write(websocket_request(server.port, issued.session_id, key=invalid_key))
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            status, headers = parse_http_head(raw)
            writer.close()
            await writer.wait_closed()
            assert status == 400
            assert b"canary" not in raw.lower()
            assert invalid_key.encode() not in raw
            assert headers["content-length"]
            assert headers["cache-control"] == "no-store"
            assert headers["x-content-type-options"] == "nosniff"
        finally:
            await server.stop()
            store.close()

    asyncio.run(scenario())


def test_logout_aborts_open_socket_without_private_close_output():
    async def scenario():
        store = SessionStore()
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, GRANT)
        context = WebSocketSecurityContext(store, routes={"/live": GRANT})

        async def app(scope, receive, send):
            await receive()
            await send({"type": "websocket.accept"})
            await asyncio.sleep(1)

        server = LocalTransportServer(app, websocket_context=context)
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(websocket_request(server.port, issued.session_id))
            await writer.drain()
            status, headers, _ = await read_http_head(reader)
            assert_safe_101(status, headers)
            await store.logout(issued.session_id)
            writer.write(masked_frame(3))
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=1)
            assert raw == b""
            writer.close()
            await writer.wait_closed()
        finally:
            await server.stop()
            store.close()

    asyncio.run(scenario())


@pytest.mark.parametrize("level", [logging.INFO, 5])
def test_non_none_asgi_result_never_reaches_logs(level, caplog):
    caplog.set_level(level)

    async def scenario():
        store = SessionStore()
        issued = await store.consume_bootstrap(store.issue_bootstrap())
        store.grant_read(issued.session_id, GRANT)
        context = WebSocketSecurityContext(store, routes={"/live": GRANT})
        effects = []

        async def app(scope, receive, send):
            effects.append("called")
            await receive()
            await send({"type": "websocket.accept"})
            return CANARY

        server = LocalTransportServer(app, websocket_context=context)
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(websocket_request(server.port, issued.session_id))
            await writer.drain()
            status, headers, _ = await read_http_head(reader)
            assert_safe_101(status, headers)
            assert await asyncio.wait_for(reader.read(), timeout=1) == b""
            assert effects == ["called"]
            writer.close()
            await writer.wait_closed()
        finally:
            await server.stop()
            store.close()

    asyncio.run(scenario())
    assert CANARY not in caplog.text
