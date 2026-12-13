import asyncio
import json

import pytest

from backend.security.middleware import (
    RouteResourcePolicy,
    RouteResourceProfile,
    secure_application,
)
from backend.security.multipart import MultipartPolicy

BOUNDARY = b"abc123"
VALID = (
    b"--abc123\r\n"
    b'Content-Disposition: form-data; name="field"\r\n\r\n'
    b"value\r\n"
    b"--abc123\r\n"
    b'Content-Disposition: form-data; name="file"; filename="a.txt"\r\n'
    b"Content-Type: text/plain\r\n\r\n"
    b"xyz\r\n"
    b"--abc123--\r\n"
)


def scope(content_type=b'multipart/form-data; boundary="abc123"'):
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/import",
        "raw_path": b"/import",
        "query_string": b"",
        "headers": [(b"content-type", content_type)],
        "client": ("127.0.0.1", 49152),
        "server": ("127.0.0.1", 49153),
    }


def policy(**changes):
    values = {
        "max_parts": 2,
        "max_fields": 1,
        "max_files": 1,
        "max_field_bytes": 5,
        "max_file_bytes": 3,
        "max_header_bytes": 1024,
        "max_header_fields": 10,
    }
    values.update(changes)
    multipart = MultipartPolicy(**values)
    profile = RouteResourceProfile(
        route_id="TEST_MULTIPART",
        request_body_limit=100_000,
        stream_request=True,
        multipart=multipart,
    )
    return RouteResourcePolicy({("POST", "/import"): profile})


def drive(app, request_scope, chunks):
    sent = []

    async def run():
        messages = [
            {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
            for index, chunk in enumerate(chunks)
        ]

        async def receive():
            if messages:
                return messages.pop(0)
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        await app(request_scope, receive, send)

    asyncio.run(run())
    return sent


def response_status(messages):
    return next(
        message["status"] for message in messages if message["type"] == "http.response.start"
    )


def response_code(messages):
    body = b"".join(
        message.get("body", b"") for message in messages if message["type"] == "http.response.body"
    )
    return json.loads(body)["error"]["code"]


async def consume_and_respond(scope, receive, send):
    while True:
        message = await receive()
        if not message.get("more_body", False):
            break
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def test_every_single_byte_split_preserves_valid_multipart_stream():
    for split in range(len(VALID) + 1):
        observed = []

        async def app(scope, receive, send, observed=observed):
            while True:
                message = await receive()
                observed.append(message["body"])
                if not message.get("more_body"):
                    break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        chunks = [VALID[:split], VALID[split:]] if split else [VALID]
        messages = drive(
            secure_application(app, resource_profiles=policy()),
            scope(),
            chunks,
        )
        assert response_status(messages) == 200
        assert b"".join(observed) == VALID


def test_single_byte_feeding_preserves_valid_multipart_stream():
    observed = []

    async def app(scope, receive, send):
        while True:
            message = await receive()
            observed.append(message["body"])
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    messages = drive(
        secure_application(app, resource_profiles=policy()),
        scope(),
        [bytes([value]) for value in VALID],
    )
    assert response_status(messages) == 200
    assert b"".join(observed) == VALID


@pytest.mark.parametrize(
    ("changes", "body", "expected_code"),
    [
        ({"max_parts": 1}, VALID, "MULTIPART_LIMIT_EXCEEDED"),
        ({"max_fields": 0}, VALID, "MULTIPART_LIMIT_EXCEEDED"),
        ({"max_files": 0}, VALID, "MULTIPART_LIMIT_EXCEEDED"),
        ({"max_field_bytes": 4}, VALID, "MULTIPART_LIMIT_EXCEEDED"),
        ({"max_file_bytes": 2}, VALID, "MULTIPART_LIMIT_EXCEEDED"),
        ({"max_header_fields": 1}, VALID, "MULTIPART_LIMIT_EXCEEDED"),
    ],
)
def test_multipart_limits_fail_before_commit(changes, body, expected_code):
    effects = []

    async def app(scope, receive, send):
        while True:
            message = await receive()
            effects.append(message["body"])
            if not message.get("more_body"):
                effects.append("committed")
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    messages = drive(
        secure_application(app, resource_profiles=policy(**changes)),
        scope(),
        [body],
    )
    assert response_status(messages) == 413
    assert response_code(messages) == expected_code
    assert "committed" not in effects


def test_malformed_header_line_endings_are_rejected():
    body = VALID.replace(b"Content-Disposition", b"Content-Disposition\nX-Bad: 1", 1)
    messages = drive(
        secure_application(consume_and_respond, resource_profiles=policy()),
        scope(),
        [body],
    )
    assert response_status(messages) == 400


def test_truncated_multipart_is_rejected():
    messages = drive(
        secure_application(consume_and_respond, resource_profiles=policy()),
        scope(),
        [VALID[:-4]],
    )
    assert response_status(messages) == 400


def test_missing_or_invalid_boundary_is_rejected_before_handler():
    for content_type in (
        b"application/json",
        b"multipart/form-data",
        b'multipart/form-data; boundary=""',
    ):
        called = False

        async def app(scope, receive, send):
            nonlocal called
            called = True

        messages = drive(
            secure_application(app, resource_profiles=policy()),
            scope(content_type),
            [VALID],
        )
        assert response_status(messages) == 400
        assert called is False


def test_mismatched_boundary_is_rejected_before_commit():
    effects = []

    async def app(scope, receive, send):
        while True:
            message = await receive()
            if not message.get("more_body", False):
                break
        effects.append("committed")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    messages = drive(
        secure_application(app, resource_profiles=policy()),
        scope(b'multipart/form-data; boundary="x"'),
        [VALID],
    )
    assert response_status(messages) == 400
    assert response_code(messages) == "MULTIPART_FORMAT_REJECTED"
    assert effects == []


def test_boundary_shaped_payload_without_valid_suffix_is_not_a_delimiter():
    body = (
        b'--abc123\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\n'
        b"xy\r\n--abc123not-a-delimiter\r\n--abc123--\r\n"
    )

    async def app(scope, receive, send):
        while True:
            message = await receive()
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    messages = drive(
        secure_application(app, resource_profiles=policy(max_file_bytes=100)),
        scope(),
        [body],
    )
    assert response_status(messages) == 200


def test_missing_content_disposition_is_rejected():
    body = b"--abc123\r\nContent-Type: text/plain\r\n\r\nxyz\r\n--abc123--\r\n"
    messages = drive(
        secure_application(consume_and_respond, resource_profiles=policy()),
        scope(),
        [body],
    )
    assert response_status(messages) == 400
