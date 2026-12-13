import asyncio
import json
import time

import pytest

from backend.security.launch import LaunchPolicy, LocalTransportServer
from backend.security.protocol import CRLF, CRLFCRLF

CANARY = "private-canary-C:/outside/token-value"


def make_app(effects):
    async def app(scope, receive, send):
        path = scope["path"]
        if path == "/raise":
            raise RuntimeError(CANARY)
        if path == "/return":
            return CANARY
        if path == "/stream":
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": CANARY.encode(), "more_body": True})
        body = await receive()
        if path == "/slow":
            await asyncio.sleep(5)
            effects.append("slow-committed")
        elif path == "/sync":
            time.sleep(0.08)
            scope["collatral.deadline"].check()
            effects.append("sync-committed")
        else:
            effects.append(path.encode() + b":" + body["body"])
        response = b'{"ok":true}'
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": response})
        return None

    return app


def request(port, method="GET", path="/ok", body=b"", headers=(), chunked=False):
    lines = [f"{method} {path} HTTP/1.1".encode(), f"Host: 127.0.0.1:{port}".encode()]
    lines.extend(headers)
    if chunked:
        lines.append(b"Transfer-Encoding: chunked")
    elif body:
        lines.append(f"Content-Length: {len(body)}".encode())
        lines.append(b"Content-Type: application/json")
    lines.append(b"Connection: close")
    return CRLF.join(lines) + CRLFCRLF + body


def parse_response(raw):
    head, separator, body = raw.partition(CRLFCRLF)
    assert separator
    lines = head.split(CRLF)
    status = int(lines[0].split(b" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        name, value = line.split(b":", 1)
        headers[name.lower().decode()] = value.strip().decode()
    return status, headers, body


def assert_safe_error(raw, expected_status, expected_code):
    status, headers, body = parse_response(raw)
    assert status == expected_status
    assert json.loads(body)["error"] == {
        "code": expected_code,
        "message": "The operation could not be completed.",
        "details": {},
    }
    assert headers["content-length"] == str(len(body))
    assert headers["connection"] == "close"
    assert headers["cache-control"] == "no-store"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert CANARY not in raw.decode(errors="ignore")


def exchange(make_request, effects, policy=None, app=None, half_close=False):
    async def run():
        selected_app = app or make_app(effects)
        async with LocalTransportServer(selected_app, policy=policy) as server:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(make_request(server.port))
            await writer.drain()
            if half_close:
                writer.write_eof()
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            writer.close()
            await writer.wait_closed()
            return raw

    return asyncio.run(run())


def test_real_loopback_server_binds_os_port_and_serves_finite_response():
    effects = []
    raw = exchange(lambda port: request(port, body=b"{}"), effects)
    status, headers, body = parse_response(raw)
    assert status == 200
    assert json.loads(body) == {"ok": True}
    assert headers["content-length"] == str(len(body))
    assert headers["connection"] == "close"
    assert effects == [b"/ok:{}"]


def test_raw_101_duplicate_content_length_fields_get_safe_431_without_effect():
    effects = []

    def malformed(port):
        head = b"POST /ok HTTP/1.1" + CRLF + f"Host: 127.0.0.1:{port}".encode() + CRLF
        return head + (b"Content-Length: 0" + CRLF) * 100 + CRLF

    raw = exchange(malformed, effects)
    assert_safe_error(raw, 431, "HEADERS_TOO_LARGE")
    assert effects == []


def test_bare_lf_request_gets_safe_400_without_effect():
    effects = []
    raw = exchange(lambda port: f"GET /ok HTTP/1.1\nHost: 127.0.0.1:{port}\n\n".encode(), effects)
    assert_safe_error(raw, 400, "REQUEST_INVALID")
    assert effects == []


def test_expect_100_gets_safe_417_and_no_informational_response():
    effects = []
    raw = exchange(
        lambda port: request(port, body=b"{}", headers=[b"Expect: 100-continue"]),
        effects,
    )
    assert_safe_error(raw, 417, "EXPECTATION_REJECTED")
    assert b"100 Continue" not in raw
    assert effects == []


@pytest.mark.parametrize(
    "headers",
    [
        [b"Expect: whatever"],
        [b"Expect: 100-continue", b"Expect: 100-continue"],
        [b"Expect: 100-continue", b"Expect: whatever"],
    ],
)
def test_unsupported_and_duplicate_expect_fields_get_safe_417_without_effect(headers):
    effects = []
    raw = exchange(lambda port: request(port, body=b"{}", headers=headers), effects)
    assert_safe_error(raw, 417, "EXPECTATION_REJECTED")
    assert b"100 Continue" not in raw
    assert effects == []


@pytest.mark.parametrize(
    "make_request",
    [
        lambda port: request(port, method="CONNECT", path="127.0.0.1:443"),
        lambda port: request(port, headers=[b"Connection: upgrade", b"Upgrade: websocket"]),
    ],
)
def test_connect_and_upgrade_are_rejected_before_application(make_request):
    effects = []
    raw = exchange(make_request, effects)
    assert_safe_error(raw, 400, "REQUEST_INVALID")
    assert effects == []


def test_raw_chunk_overhead_counts_toward_body_limit():
    effects = []
    raw_body = b"2;extension=exceeds-limit" + CRLF + b"{}" + CRLF + b"0" + CRLFCRLF
    raw = exchange(
        lambda port: request(port, body=raw_body, chunked=True),
        effects,
        policy=LaunchPolicy(max_body_bytes=16),
    )
    assert_safe_error(raw, 413, "BODY_TOO_LARGE")
    assert effects == []


def test_malformed_chunk_after_valid_head_cancels_without_effect():
    effects = []
    raw = exchange(lambda port: request(port, body=b"Z" + CRLF, chunked=True), effects)
    assert_safe_error(raw, 400, "REQUEST_INVALID")
    assert effects == []


def test_pipeline_is_rejected_before_first_handler_commits():
    effects = []
    raw = exchange(lambda port: request(port, path="/slow") + request(port), effects)
    assert_safe_error(raw, 400, "PIPELINE_REJECTED")
    assert effects == []


def test_slow_incomplete_headers_use_absolute_deadline():
    effects = []
    raw = exchange(
        lambda _port: b"GET /ok HTTP/1.1" + CRLF,
        effects,
        policy=LaunchPolicy(deadline_seconds=0.05),
    )
    assert_safe_error(raw, 408, "REQUEST_DEADLINE")
    assert effects == []


def test_slow_body_uses_absolute_deadline_and_never_commits():
    effects = []
    raw = exchange(
        lambda port: request(port, body=b"1" + CRLF, chunked=True),
        effects,
        policy=LaunchPolicy(deadline_seconds=0.05),
    )
    assert_safe_error(raw, 408, "REQUEST_DEADLINE")
    assert effects == []


def test_slow_async_handler_is_cancelled_before_commit():
    effects = []
    raw = exchange(
        lambda port: request(port, path="/slow"),
        effects,
        policy=LaunchPolicy(deadline_seconds=0.05),
    )
    assert_safe_error(raw, 408, "REQUEST_DEADLINE")
    assert effects == []


def test_sync_delay_past_deadline_cannot_commit_before_check():
    effects = []
    raw = exchange(
        lambda port: request(port, path="/sync"),
        effects,
        policy=LaunchPolicy(deadline_seconds=0.02),
    )
    assert_safe_error(raw, 408, "REQUEST_DEADLINE")
    assert effects == []


@pytest.mark.parametrize("path", ["/raise", "/return", "/stream"])
def test_exception_return_and_streaming_canaries_stay_out_of_response_and_logs(path, caplog):
    effects = []
    caplog.set_level(5)
    raw = exchange(lambda port: request(port, path=path), effects)
    assert_safe_error(raw, 500, "INTERNAL_ERROR")
    assert CANARY not in caplog.text


@pytest.mark.parametrize(
    "make_request",
    [
        lambda _port: b"GET /ok HTTP/1.1" + CRLF,
        lambda port: request(port, body=b"{}")[:-2],
        lambda port: request(port, body=b"2" + CRLF + b"{}", chunked=True),
        lambda port: request(port, body=b"1" + CRLF + b"0" + CRLF + b"X-T: 1", chunked=True),
    ],
)
def test_half_close_during_truncated_input_gets_safe_400_without_effect(make_request):
    effects = []
    raw = exchange(make_request, effects, half_close=True)
    assert_safe_error(raw, 400, "REQUEST_TRUNCATED")
    assert effects == []


def test_one_connection_timeout_does_not_cancel_another_connection():
    effects = []

    async def run():
        async with LocalTransportServer(
            make_app(effects),
            policy=LaunchPolicy(deadline_seconds=0.1),
        ) as server:
            slow_reader, slow_writer = await asyncio.open_connection("127.0.0.1", server.port)
            good_reader, good_writer = await asyncio.open_connection("127.0.0.1", server.port)
            slow_writer.write(b"GET /slow HTTP/1.1" + CRLF)
            await slow_writer.drain()
            good_writer.write(request(server.port))
            await good_writer.drain()
            good_raw = await asyncio.wait_for(good_reader.read(), timeout=1)
            slow_raw = await asyncio.wait_for(slow_reader.read(), timeout=1)
            good_writer.close()
            slow_writer.close()
            await good_writer.wait_closed()
            await slow_writer.wait_closed()
            return good_raw, slow_raw

    good_raw, slow_raw = asyncio.run(run())
    assert parse_response(good_raw)[0] == 200
    assert_safe_error(slow_raw, 408, "REQUEST_DEADLINE")
    assert effects == [b"/ok:"]


@pytest.mark.parametrize("stage", ["headers", "body", "handler"])
def test_shutdown_during_active_work_closes_and_settles(stage):
    effects = []

    async def run():
        server = LocalTransportServer(
            make_app(effects),
            policy=LaunchPolicy(deadline_seconds=30, shutdown_grace_seconds=0.1),
        )
        await server.start()
        reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
        if stage == "headers":
            writer.write(b"GET /ok HTTP/1.1" + CRLF)
        elif stage == "body":
            writer.write(request(server.port, body=b"1" + CRLF, chunked=True))
        else:
            writer.write(request(server.port, path="/slow"))
        await writer.drain()
        if stage == "handler":
            await asyncio.sleep(0.05)
        await asyncio.wait_for(server.stop(), timeout=2)
        await asyncio.wait_for(reader.read(), timeout=1)
        writer.close()
        await writer.wait_closed()
        assert server.server is not None
        assert not server.server_state.tasks
        assert not server.server_state.connections

    asyncio.run(run())
    assert effects == []
