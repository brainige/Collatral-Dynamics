import asyncio
import json

import pytest

from backend.security.launch import LocalTransportServer
from backend.security.middleware import (
    ResponseProtocolError,
    RouteResourcePolicy,
    RouteResourceProfile,
    secure_application,
)


def scope(method="POST", path="/import", headers=None):
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": headers or [],
        "client": ("127.0.0.1", 49152),
        "server": ("127.0.0.1", 49153),
    }


def request_messages(*chunks):
    messages = [
        {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
        for index, chunk in enumerate(chunks)
    ]
    return messages or [{"type": "http.request", "body": b"", "more_body": False}]


def drive(app, request_scope, messages):
    sent = []

    async def run():
        async def receive():
            if messages:
                return messages.pop(0)
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        await app(request_scope, receive, send)

    asyncio.run(run())
    return sent


def response_parts(messages):
    start = next(message for message in messages if message["type"] == "http.response.start")
    bodies = [
        message.get("body", b"") for message in messages if message["type"] == "http.response.body"
    ]
    headers = {key.decode(): value.decode() for key, value in start["headers"]}
    return start["status"], headers, b"".join(bodies)


def import_profile(**changes):
    values = {
        "route_id": "TEST_IMPORT",
        "request_body_limit": 4,
        "request_deadline_seconds": 120.0,
        "stream_request": True,
    }
    values.update(changes)
    return RouteResourceProfile(**values)


def policy(profile):
    return RouteResourcePolicy(
        {
            ("POST", "/import"): profile,
            ("GET", "/import"): profile,
            ("HEAD", "/import"): profile,
        }
    )


def test_route_profile_streams_decoded_request_chunks_without_joining():
    observed = []

    async def app(scope, receive, send):
        observed.append(await receive())
        observed.append(await receive())
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    profile = import_profile()
    messages = drive(
        secure_application(app, resource_profiles=policy(profile)),
        scope(),
        request_messages(b"12", b"34"),
    )
    status, _, _ = response_parts(messages)
    assert status == 200
    assert [message["body"] for message in observed] == [b"12", b"34"]


def test_request_overflow_chunk_never_reaches_handler():
    observed = []

    async def app(scope, receive, send):
        observed.append(await receive())
        observed.append(await receive())
        observed.append("committed")

    profile = import_profile()
    messages = drive(
        secure_application(app, resource_profiles=policy(profile)),
        scope(),
        request_messages(b"12", b"345"),
    )
    status, _, body = response_parts(messages)
    assert status == 413
    assert json.loads(body)["error"]["code"] == "BODY_TOO_LARGE"
    assert observed == [{"type": "http.request", "body": b"12", "more_body": True}]


def test_known_length_response_stream_passes_all_chunks_and_headers():
    async def app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/octet-stream"),
                    (b"content-length", b"4"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"ab", "more_body": True})
        await send({"type": "http.response.body", "body": b"cd", "more_body": False})

    profile = import_profile(response_stream_limit=4)
    messages = drive(
        secure_application(app, resource_profiles=policy(profile)),
        scope(method="GET", path="/import"),
        request_messages(),
    )
    status, headers, body = response_parts(messages)
    assert status == 200
    assert headers["content-length"] == "4"
    assert headers["x-content-type-options"] == "nosniff"
    assert body == b"abcd"
    assert [
        message["more_body"] for message in messages if message["type"] == "http.response.body"
    ] == [True, False]


def test_streaming_response_requires_declared_length_before_first_write():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"secret", "more_body": True})

    profile = import_profile(response_stream_limit=4)
    messages = drive(
        secure_application(app, resource_profiles=policy(profile)),
        scope(method="GET", path="/import"),
        request_messages(),
    )
    status, _, body = response_parts(messages)
    assert status == 500
    assert b"secret" not in body
    assert len([message for message in messages if message["type"] == "http.response.start"]) == 1


def test_streaming_overflow_chunk_is_not_written():
    async def app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-length", b"4")],
            }
        )
        await send({"type": "http.response.body", "body": b"ab", "more_body": True})
        await send({"type": "http.response.body", "body": b"cde", "more_body": False})

    profile = import_profile(response_stream_limit=4)
    with pytest.raises(ResponseProtocolError):
        drive(
            secure_application(app, resource_profiles=policy(profile)),
            scope(method="GET", path="/import"),
            request_messages(),
        )


def test_streaming_declared_length_mismatch_fails_instead_of_completing():
    async def app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-length", b"4")],
            }
        )
        await send({"type": "http.response.body", "body": b"ab", "more_body": True})
        await send({"type": "http.response.body", "body": b"c", "more_body": False})

    profile = import_profile(response_stream_limit=4)
    with pytest.raises(ResponseProtocolError):
        drive(
            secure_application(app, resource_profiles=policy(profile)),
            scope(method="GET", path="/import"),
            request_messages(),
        )


def test_head_stream_preserves_length_and_suppresses_every_body_chunk():
    async def app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-length", b"4")],
            }
        )
        await send({"type": "http.response.body", "body": b"ab", "more_body": True})
        await send({"type": "http.response.body", "body": b"cd", "more_body": False})

    profile = import_profile(response_stream_limit=4)
    messages = drive(
        secure_application(app, resource_profiles=policy(profile)),
        scope(method="HEAD", path="/import"),
        request_messages(),
    )
    status, headers, body = response_parts(messages)
    assert status == 200
    assert headers["content-length"] == "4"
    assert body == b""


def test_real_server_uses_route_specific_raw_body_limit():
    async def scenario():
        effects = []

        async def app(scope, receive, send):
            effects.append("called")

        profile = import_profile()
        server = LocalTransportServer(app, resource_profiles=policy(profile))
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(
                b"POST /import HTTP/1.1\r\n"
                + f"Host: 127.0.0.1:{server.port}\r\n".encode()
                + b"Content-Length: 5\r\nContent-Type: application/octet-stream\r\n\r\n12345"
            )
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=2)
            assert raw.startswith(b"HTTP/1.1 413")
            assert effects == []
            writer.close()
            await writer.wait_closed()
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_profile_rejects_non_exact_or_unbounded_configuration():
    with pytest.raises(ValueError):
        import_profile(request_body_limit=0)
    with pytest.raises(ValueError):
        import_profile(request_deadline_seconds=0)
    with pytest.raises(ValueError):
        import_profile(response_stream_limit=0)
    with pytest.raises(ValueError):
        RouteResourcePolicy({("POST", "/other"): import_profile(route_id="lower")})
