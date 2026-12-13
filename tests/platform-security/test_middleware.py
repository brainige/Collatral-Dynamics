import asyncio
import json
import time

import pytest
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict

from backend.security.headers import build_error_response
from backend.security.middleware import (
    RequestDeadline,
    RequestRejection,
    secure_application,
)

CANARY = "private-canary-C:/outside/token-value"


def scope(method="POST", headers=None, path="/"):
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers or [],
        "client": ("127.0.0.1", 49152),
        "server": ("127.0.0.1", 49153),
    }


def request_messages(*chunks, disconnect=False):
    messages = []
    for index, chunk in enumerate(chunks):
        messages.append(
            {
                "type": "http.request",
                "body": chunk,
                "more_body": index < len(chunks) - 1,
            }
        )
    if not messages:
        messages.append({"type": "http.request", "body": b"", "more_body": False})
    if disconnect:
        messages[0]["more_body"] = True
        messages.insert(1, {"type": "http.disconnect"})
    return messages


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


def json_response_app(observed, effects):
    async def app(scope, receive, send):
        first = await receive()
        second = await receive()
        observed.extend([first, second])
        scope["collatral.deadline"].check()
        effects.append("committed")
        body = b'{"ok":true}'
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})

    return app


def test_chunked_body_is_replayed_byte_for_byte_before_commit():
    observed = []
    effects = []
    app = secure_application(json_response_app(observed, effects))
    messages = drive(app, scope(), request_messages(b'{"a":', b"1}"))
    status, headers, body = response_parts(messages)
    assert status == 200
    assert observed[0]["body"] == b'{"a":1}'
    assert observed[0]["more_body"] is False
    assert effects == ["committed"]
    assert headers["content-length"] == str(len(body))
    assert headers["connection"] == "close"


def test_declared_length_over_limit_rejects_before_body_or_handler():
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    request_scope = scope(headers=[(b"content-length", b"1048577")])
    messages = drive(secure_application(app), request_scope, [])
    status, _, body = response_parts(messages)
    assert status == 413
    assert json.loads(body)["error"]["code"] == "BODY_TOO_LARGE"
    assert called is False


def test_actual_decoded_bytes_over_limit_reject_despite_length_lie():
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    request_scope = scope(headers=[(b"content-length", b"1")])
    messages = drive(
        secure_application(app, max_body_bytes=4), request_scope, request_messages(b"12345")
    )
    status, _, body = response_parts(messages)
    assert status == 413
    assert json.loads(body)["error"]["code"] == "BODY_TOO_LARGE"
    assert called is False


def test_unread_head_body_cannot_bypass_the_limit():
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    messages = drive(
        secure_application(app, max_body_bytes=4), scope(method="HEAD"), request_messages(b"12345")
    )
    status, headers, body = response_parts(messages)
    assert status == 413
    assert body == b""
    assert headers["content-length"] == str(len(build_error_response(413, "BODY_TOO_LARGE").body))
    assert called is False


def test_partial_disconnect_is_never_treated_as_end_of_message():
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    messages = drive(
        secure_application(app), scope(), request_messages(b"partial", disconnect=True)
    )
    status, _, body = response_parts(messages)
    assert status == 400
    assert json.loads(body)["error"]["code"] == "REQUEST_TRUNCATED"
    assert called is False


def test_slow_body_uses_absolute_deadline_and_has_no_handler_effect():
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    async def slow_messages():
        yield {"type": "http.request", "body": b"a", "more_body": True}
        await asyncio.sleep(0.05)
        yield {"type": "http.request", "body": b"b", "more_body": False}

    async def run():
        sent = []
        iterator = slow_messages()

        async def receive():
            return await anext(iterator)

        async def send(message):
            sent.append(message)

        await secure_application(app, deadline_seconds=0.005)(scope(), receive, send)
        return sent

    status, _, body = response_parts(asyncio.run(run()))
    assert status == 408
    assert json.loads(body)["error"]["code"] == "REQUEST_DEADLINE"
    assert called is False


def test_pre_commit_deadline_check_prevents_effect_after_sync_delay():
    effects = []

    async def app(scope, receive, send):
        await receive()
        scope["collatral.deadline"].deadline_at = scope["collatral.deadline"].clock() - 1
        scope["collatral.deadline"].check()
        effects.append("committed")

    messages = drive(secure_application(app), scope(), request_messages(b"{}"))
    status, _, body = response_parts(messages)
    assert status == 408
    assert json.loads(body)["error"]["code"] == "REQUEST_DEADLINE"
    assert effects == []


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    count: int


def fastapi_app():
    app = FastAPI()

    @app.post("/")
    async def endpoint(payload: Payload):
        return {"count": payload.count}

    return app


def test_fastapi_validation_error_cannot_echo_input_or_details():
    messages = drive(
        secure_application(fastapi_app()),
        scope(),
        request_messages(b'{"count":' + CANARY.encode() + b"}"),
    )
    status, headers, body = response_parts(messages)
    assert status == 422
    assert json.loads(body)["error"] == {
        "code": "REQUEST_SCHEMA_REJECTED",
        "message": "The operation could not be completed.",
        "details": {},
    }
    assert CANARY not in body.decode(errors="ignore")
    assert CANARY not in repr(headers)


def test_http_exception_detail_and_headers_are_removed():
    app = FastAPI()

    @app.post("/")
    async def endpoint():
        raise HTTPException(status_code=403, detail=CANARY, headers={"X-Canary": CANARY})

    messages = drive(secure_application(app), scope(), request_messages(b"{}"))
    status, headers, body = response_parts(messages)
    assert status == 403
    assert json.loads(body)["error"]["details"] == {}
    assert CANARY not in body.decode()
    assert CANARY not in repr(headers)


@pytest.mark.parametrize(
    ("method", "path", "expected_status"),
    [("GET", "/missing", 404), ("PUT", "/", 405)],
)
def test_default_framework_errors_use_safe_envelope(method, path, expected_status):
    messages = drive(
        secure_application(fastapi_app()), scope(method=method, path=path), request_messages()
    )
    status, _, body = response_parts(messages)
    assert status == expected_status
    assert json.loads(body)["error"]["details"] == {}


def test_unexpected_exception_returns_safe_500_without_canary():
    app = FastAPI()

    @app.post("/")
    async def endpoint():
        raise RuntimeError(CANARY)

    messages = drive(secure_application(app), scope(), request_messages(b"{}"))
    status, headers, body = response_parts(messages)
    assert status == 500
    assert json.loads(body)["error"]["details"] == {}
    assert CANARY not in body.decode()
    assert CANARY not in repr(headers)


def test_streaming_response_is_rejected_before_any_chunk_is_written():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": CANARY.encode(), "more_body": True})

    messages = drive(secure_application(app), scope(), request_messages())
    status, headers, body = response_parts(messages)
    assert status == 500
    assert json.loads(body)["error"]["details"] == {}
    assert CANARY not in body.decode()
    assert CANARY not in repr(headers)
    assert len([message for message in messages if message["type"] == "http.response.start"]) == 1


@pytest.mark.parametrize("unsupported_status", [204, 304])
def test_no_body_status_forms_are_rejected_by_this_slice(unsupported_status):
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": unsupported_status, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    messages = drive(secure_application(app), scope(), request_messages())
    status, _, body = response_parts(messages)
    assert status == 500
    assert json.loads(body)["error"]["details"] == {}


def test_head_response_has_no_body_and_preserves_representation_length():
    async def app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/plain")],
            }
        )
        await send({"type": "http.response.body", "body": b"representation"})

    messages = drive(secure_application(app), scope(method="HEAD"), request_messages())
    status, headers, body = response_parts(messages)
    assert status == 200
    assert body == b""
    assert headers["content-length"] == str(len(b"representation"))


def test_non_none_asgi_return_cannot_become_a_log_or_response_canary():
    async def app(scope, receive, send):
        return CANARY

    messages = drive(secure_application(app), scope(), request_messages())
    status, _, body = response_parts(messages)
    assert status == 500
    assert CANARY not in body.decode()


def test_safe_internal_error_code_is_preserved():
    async def app(scope, receive, send):
        response = build_error_response(403, "CSRF_REJECTED")
        await send(
            {"type": "http.response.start", "status": response.status, "headers": response.headers}
        )
        await send({"type": "http.response.body", "body": response.body})

    messages = drive(secure_application(app), scope(), request_messages())
    status, _, body = response_parts(messages)
    assert status == 403
    assert json.loads(body)["error"]["code"] == "CSRF_REJECTED"


def test_deadline_rejects_expired_value_before_application():
    clock = time.monotonic
    deadline = RequestDeadline(clock=clock, deadline_at=clock() - 1)
    with pytest.raises(RequestRejection) as caught:
        deadline.check()
    assert caught.value.code == "REQUEST_DEADLINE"
