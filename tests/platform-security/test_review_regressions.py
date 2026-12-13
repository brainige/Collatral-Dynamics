import asyncio
from types import SimpleNamespace

import pytest
from test_middleware import drive, request_messages, response_parts, scope
from test_server import CANARY, assert_safe_error, exchange, parse_response, request

from backend.security.audit import SecurityAudit
from backend.security.bounded_json import JsonRejection, decode_json
from backend.security.headers import build_error_response
from backend.security.launch import LaunchPolicy, LocalTransportServer
from backend.security.middleware import (
    RouteResourcePolicy,
    RouteResourceProfile,
    secure_application,
)
from backend.security.protocol import CRLF, CRLFCRLF, GuardedH11Protocol
from contracts.api.errors import ApiErrorResponse


@pytest.mark.parametrize(
    "body",
    [
        b'"' + bytes.fromhex("5c") + b'uD800"',
        b'{"' + bytes.fromhex("5c") + b'uD800":1}',
    ],
)
def test_escaped_lone_surrogates_are_bounded_json_rejections(body):
    with pytest.raises(JsonRejection) as caught:
        decode_json(body)
    assert caught.value.code == "JSON_INVALID"


def test_decoder_recursion_limit_cannot_change_nesting_rejection_code():
    body = b"[" * 50_000 + b"0" + b"]" * 50_000
    with pytest.raises(JsonRejection) as caught:
        decode_json(body)
    assert caught.value.code == "INPUT_NESTING_TOO_DEEP"


def test_replay_incomplete_uses_canonical_contract_message():
    response = build_error_response(409, "REPLAY_INCOMPLETE")
    payload = ApiErrorResponse.model_validate_json(response.body)
    assert payload.error.message == "Exact replay is incomplete."
    assert payload.error.details == {}


def test_response_boundary_preserves_canonical_replay_error():
    body = b'{"error":{"code":"REPLAY_INCOMPLETE","message":"Exact replay is incomplete.","details":{}}}'

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 409, "headers": []})
        await send({"type": "http.response.body", "body": body})

    messages = drive(secure_application(app), scope(), request_messages())
    status, _, response_body = response_parts(messages)
    assert status == 409
    payload = ApiErrorResponse.model_validate_json(response_body)
    assert payload.error.code == "REPLAY_INCOMPLETE"
    assert payload.error.message == "Exact replay is incomplete."


def test_unusual_valid_method_cannot_turn_body_rejection_into_500():
    effects = []

    def unusual(port):
        return (
            b"X-FOO /ok HTTP/1.1"
            + CRLF
            + f"Host: 127.0.0.1:{port}".encode()
            + CRLF
            + b"Content-Length: 1048577"
            + CRLFCRLF
        )

    raw = exchange(unusual, effects)
    assert_safe_error(raw, 413, "BODY_TOO_LARGE")
    assert effects == []


@pytest.mark.parametrize("ending", [b"\n", b"\r\nHost: x\n\r\n"])
def test_malformed_line_endings_preserve_head_bodyless_response(ending):
    effects = []

    def malformed(port):
        if ending == b"\n":
            return b"HEAD /ok HTTP/1.1\nHost: x\n\n"
        return b"HEAD /ok HTTP/1.1" + ending

    raw = exchange(malformed, effects)
    status, headers, body = parse_response(raw)
    assert status == 400
    assert body == b""
    assert int(headers["content-length"]) > 0
    assert effects == []


@pytest.mark.parametrize("control", [0, 1, 31, 127])
def test_content_type_control_bytes_get_safe_500(control):
    effects = []

    async def app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/plain" + bytes([control]))],
            }
        )
        await send({"type": "http.response.body", "body": CANARY.encode()})

    raw = exchange(lambda port: request(port), effects, app=app)
    assert_safe_error(raw, 500, "INTERNAL_ERROR")


def large_response_app(body):
    async def app(scope, receive, send):
        await receive()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/octet-stream"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    return app


class PendingTransport:
    def __init__(self, on_abort=None):
        self.closing = False
        self.close_calls = 0
        self.abort_calls = 0
        self.writes = []
        self.on_abort = on_abort

    def is_closing(self):
        return self.closing

    def write(self, data):
        self.writes.append(data)

    def close(self):
        self.closing = True
        self.close_calls += 1

    def abort(self):
        self.closing = True
        self.abort_calls += 1
        if self.on_abort is not None:
            self.on_abort()


def test_pending_output_deadline_aborts_transport_after_write_queue():
    async def run():
        transport = PendingTransport()
        cancelled = []
        protocol = object.__new__(GuardedH11Protocol)
        protocol.transport = transport
        protocol._deadline_handle = SimpleNamespace(cancel=lambda: cancelled.append(True))
        protocol._terminal = False
        protocol._request_task = None
        protocol._terminal_task = None
        protocol.cycle = SimpleNamespace(
            response_started=True,
            response_complete=True,
            disconnected=False,
            keep_alive=False,
            scope={"method": "POST"},
        )
        protocol.flow = None
        protocol.audit = SecurityAudit()
        protocol.loop = asyncio.get_running_loop()
        protocol.tasks = set()
        protocol.server_state = SimpleNamespace(total_requests=0)
        protocol.on_response_complete()
        assert transport.close_calls == 1
        assert cancelled == []
        protocol._on_deadline()
        await asyncio.sleep(0)
        assert transport.abort_calls >= 1
        assert protocol._terminal is True
        assert transport.writes == []
        protocol._cancel_deadline()

    asyncio.run(run())


def test_fast_reader_receives_complete_large_body_without_integrity_loss():
    body = b"x" * (4 * 1024 * 1024)

    async def run():
        profiles = RouteResourcePolicy(
            default_profile=RouteResourceProfile(
                route_id="TEST_LARGE_RESPONSE",
                response_body_limit=4 * 1024 * 1024,
                response_stream_limit=4 * 1024 * 1024,
            )
        )
        async with LocalTransportServer(
            large_response_app(body),
            policy=LaunchPolicy(deadline_seconds=2),
            resource_profiles=profiles,
        ) as server:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(request(server.port))
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=3)
            writer.close()
            await writer.wait_closed()
            return raw

    raw = asyncio.run(run())
    status, _, response_body = parse_response(raw)
    assert status == 200
    assert response_body == body


def test_forced_shutdown_aborts_stalled_output_and_settles():
    async def run():
        server = LocalTransportServer(large_response_app(b"x"))
        server.server = SimpleNamespace(should_exit=False)
        server.server_state = SimpleNamespace(connections=set(), tasks=set())
        connection = None

        def settled_abort():
            server.server_state.connections.discard(connection)

        transport = PendingTransport(on_abort=settled_abort)

        class FakeConnection:
            def __init__(self, transport):
                self.transport = transport

        connection = FakeConnection(transport)
        server.server_state.connections.add(connection)
        server._serve_task = asyncio.create_task(asyncio.sleep(0))
        await server._serve_task
        await asyncio.wait_for(server.stop(), timeout=1)
        assert transport.abort_calls == 1
        assert transport.close_calls == 0
        assert not server.server_state.tasks
        assert not server.server_state.connections

    asyncio.run(run())
