from test_browser_app import response_json
from test_multipart import VALID
from test_route_registration import (
    credentials,
    json_definition,
    make_stack,
    multipart_definition,
    mutation,
    valid_json,
)

import backend.security.registration as registration
from backend.security.registration import RouteRegistry


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_expired_json_validation_stops_before_authorizer_or_handler(monkeypatch):
    clock = FakeClock()
    calls = []
    original_decode = registration.decode_json

    def expiring_decode(body, model):
        clock.now = 100
        return original_decode(body, model)

    async def authorizer(scope, value):
        calls.append("authorizer")
        return True

    async def handler(request, send):
        calls.append("handler")

    monkeypatch.setattr(registration, "decode_json", expiring_decode)
    store, app = make_stack(
        RouteRegistry([json_definition(handler, authorizer=authorizer)]),
        clock=clock,
    )
    cookie, csrf = credentials(store, app)
    status, _, body = mutation(app, cookie, csrf, "/test/json", valid_json(), b"application/json")
    assert status == 408
    assert response_json(body)["error"]["code"] == "REQUEST_DEADLINE"
    assert calls == []


def test_expired_multipart_validation_stops_before_authorizer_or_handler():
    clock = FakeClock()
    calls = []

    async def validator(scope, receive):
        while True:
            message = await receive()
            if not message.get("more_body", False):
                break
        clock.now = 100
        return b"validated"

    async def authorizer(scope, value):
        calls.append("authorizer")
        return True

    async def handler(request, send):
        calls.append("handler")

    store, app = make_stack(
        RouteRegistry([multipart_definition(handler, validator=validator, authorizer=authorizer)]),
        clock=clock,
    )
    cookie, csrf = credentials(store, app)
    status, _, body = mutation(
        app,
        cookie,
        csrf,
        "/test/multipart",
        VALID,
        b'multipart/form-data; boundary="abc123"',
    )
    assert status == 408
    assert response_json(body)["error"]["code"] == "REQUEST_DEADLINE"
    assert calls == []


def test_expired_authorizer_stops_before_handler_or_commit():
    clock = FakeClock()
    effects = []

    async def authorizer(scope, value):
        clock.now = 100
        return True

    async def handler(request, send):
        effects.append("handler")
        request.commit(lambda: effects.append("commit"))

    store, app = make_stack(
        RouteRegistry([json_definition(handler, authorizer=authorizer)]),
        clock=clock,
    )
    cookie, csrf = credentials(store, app)
    status, _, body = mutation(app, cookie, csrf, "/test/json", valid_json(), b"application/json")
    assert status == 408
    assert response_json(body)["error"]["code"] == "REQUEST_DEADLINE"
    assert effects == []


def test_expired_commit_executes_no_effect():
    clock = FakeClock()
    effects = []

    async def handler(request, send):
        clock.now = 100
        request.commit(lambda: effects.append("commit"))

    store, app = make_stack(RouteRegistry([multipart_definition(handler)]), clock=clock)
    cookie, csrf = credentials(store, app)
    status, _, body = mutation(
        app,
        cookie,
        csrf,
        "/test/multipart",
        VALID,
        b'multipart/form-data; boundary="abc123"',
    )
    assert status == 408
    assert response_json(body)["error"]["code"] == "REQUEST_DEADLINE"
    assert effects == []
