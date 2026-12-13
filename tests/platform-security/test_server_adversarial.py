import asyncio
import json

import pytest
from fastapi import FastAPI
from test_server import CANARY, assert_safe_error, exchange, parse_response, request

from backend.security.launch import LaunchPolicy, LocalTransportServer
from backend.security.middleware import RouteResourcePolicy, RouteResourceProfile
from backend.security.protocol import CRLF, CRLFCRLF


@pytest.mark.parametrize(
    "host_line",
    [
        b"Host: attacker.example",
        b"Host: localhost",
        b"Host: 127.0.0.2",
        b"Host: 127.0.0.1:1",
    ],
)
def test_foreign_host_and_dns_rebinding_are_rejected_without_effect(host_line):
    effects = []

    def malformed(port):
        return b"GET /ok HTTP/1.1" + CRLF + host_line + CRLFCRLF

    raw = exchange(malformed, effects)
    assert_safe_error(raw, 400, "HOST_REJECTED")
    assert effects == []


def test_transfer_encoding_with_content_length_is_rejected_before_framing():
    effects = []
    raw_body = b"2" + CRLF + b"{}" + CRLF + b"0" + CRLFCRLF
    raw = exchange(
        lambda port: request(port, body=raw_body, headers=[b"Transfer-Encoding: chunked"]),
        effects,
    )
    assert_safe_error(raw, 400, "REQUEST_INVALID")
    assert effects == []


def test_conflicting_content_lengths_are_rejected_without_effect():
    effects = []

    def malformed(port):
        return (
            b"POST /ok HTTP/1.1"
            + CRLF
            + f"Host: 127.0.0.1:{port}".encode()
            + CRLF
            + b"Content-Length: 0"
            + CRLF
            + b"Content-Length: 1"
            + CRLFCRLF
        )

    raw = exchange(malformed, effects)
    assert_safe_error(raw, 400, "REQUEST_INVALID")
    assert effects == []


@pytest.mark.parametrize("encoding", [b"gzip", b"chunked, chunked"])
def test_unsupported_or_repeated_transfer_encoding_preserves_501_status(encoding):
    effects = []

    def malformed(port):
        return request(port, headers=[b"Transfer-Encoding: " + encoding])

    raw = exchange(malformed, effects)
    assert_safe_error(raw, 501, "REQUEST_INVALID")
    assert effects == []


def test_identical_duplicate_content_length_is_processed_once():
    effects = []

    def valid(port):
        return (
            b"POST /ok HTTP/1.1"
            + CRLF
            + f"Host: 127.0.0.1:{port}".encode()
            + CRLF
            + b"Content-Length: 0"
            + CRLF
            + b"Content-Length: 0"
            + CRLFCRLF
        )

    raw = exchange(valid, effects)
    assert parse_response(raw)[0] == 200
    assert effects == [b"/ok:"]


def test_real_head_over_limit_has_no_body_and_no_handler_effect():
    effects = []
    raw = exchange(
        lambda port: request(port, method="HEAD", body=b"12345"),
        effects,
        policy=LaunchPolicy(max_body_bytes=4),
    )
    status, headers, body = parse_response(raw)
    assert status == 413
    assert body == b""
    assert int(headers["content-length"]) > 0
    assert effects == []


def test_real_head_success_uses_representation_length_without_body():
    effects = []
    raw = exchange(lambda port: request(port, method="HEAD"), effects)
    status, headers, body = parse_response(raw)
    assert status == 200
    assert body == b""
    assert headers["content-length"] == str(len(b'{"ok":true}'))
    assert effects == [b"/ok:"]


@pytest.mark.parametrize("debug", [False, True])
def test_fastapi_debug_and_production_errors_are_both_normalised(debug):
    effects = []
    app = FastAPI(debug=debug)

    @app.get("/ok")
    async def endpoint():
        raise RuntimeError(CANARY)

    raw = exchange(lambda port: request(port), effects, app=app)
    assert_safe_error(raw, 500, "INTERNAL_ERROR")


def test_trace_capture_does_not_log_scope_query_headers_body_or_return_canaries(caplog):
    effects = []
    caplog.set_level(5)

    async def app(scope, receive, send):
        await receive()
        return CANARY

    raw = exchange(
        lambda port: request(
            port,
            path="/ok?credential=" + CANARY,
            body=CANARY.encode(),
            headers=[b"X-Canary: " + CANARY.encode()],
        ),
        effects,
        app=app,
    )
    assert_safe_error(raw, 500, "INTERNAL_ERROR")
    assert CANARY not in caplog.text


def test_invalid_asgi_body_before_start_is_replaced_with_safe_500():
    effects = []

    async def app(scope, receive, send):
        await send({"type": "http.response.body", "body": CANARY.encode()})

    raw = exchange(lambda port: request(port), effects, app=app)
    assert_safe_error(raw, 500, "INTERNAL_ERROR")


def test_exception_after_complete_response_does_not_emit_second_response_or_log(caplog):
    effects = []
    caplog.set_level(5)

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b'{"ok":true}'})
        raise RuntimeError(CANARY)

    raw = exchange(lambda port: request(port), effects, app=app)
    status, _, body = parse_response(raw)
    assert status == 200
    assert json.loads(body) == {"ok": True}
    assert b"HTTP/1.1 500" not in raw
    assert CANARY not in caplog.text


def test_http_10_valid_request_still_uses_safe_finite_response():
    effects = []

    def http10(port):
        return request(port).replace(b"HTTP/1.1", b"HTTP/1.0", 1)

    raw = exchange(http10, effects)
    status, headers, body = parse_response(raw)
    assert status == 200
    assert headers["content-length"] == str(len(body))
    assert effects == [b"/ok:"]


def test_slow_reader_post_start_deadline_closes_without_second_response_or_lingering_tasks():
    handler_finished = []

    async def large_app(scope, receive, send):
        await receive()
        body = b"x" * (4 * 1024 * 1024)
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
        handler_finished.append(True)
        await send({"type": "http.response.body", "body": body})

    async def run():
        profiles = RouteResourcePolicy(
            default_profile=RouteResourceProfile(
                route_id="TEST_LARGE_RESPONSE",
                response_body_limit=4 * 1024 * 1024,
                response_stream_limit=4 * 1024 * 1024,
            )
        )
        async with LocalTransportServer(
            large_app,
            policy=LaunchPolicy(deadline_seconds=0.2),
            resource_profiles=profiles,
        ) as server:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(request(server.port))
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            writer.close()
            await writer.wait_closed()
            assert not server.server_state.tasks
            assert not server.server_state.connections
            return raw

    raw = asyncio.run(run())
    assert handler_finished == [True]
    assert b"HTTP/1.1 500" not in raw
    assert CANARY not in raw.decode(errors="ignore")
