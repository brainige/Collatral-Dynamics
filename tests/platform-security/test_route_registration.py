import json
from dataclasses import replace

import pytest
from pydantic import BaseModel, ConfigDict, Field
from test_browser_app import HOST, ORIGIN, authorised_get, bootstrap, drive, response_json
from test_multipart import VALID

from backend.security.launch import SecurityConfigError
from backend.security.middleware import RouteResourceProfile, secure_application
from backend.security.multipart import MultipartPolicy
from backend.security.registration import (
    ContentPolicy,
    ResponsePolicy,
    RouteDefinition,
    RouteRegistry,
    WebSocketRouteDefinition,
    build_registered_browser_app,
)
from backend.security.sessions import SessionStore
from backend.security.websocket import ReadGrant, WebSocketSecurityContext


class MutationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: str = Field(min_length=1, max_length=16)


async def allow(scope, value):
    return scope.get("collatral.session") is not None


async def deny(scope, value):
    return False


def response_policy(**changes):
    values = {
        "content_type": b"application/json",
        "max_bytes": 1024,
        "streaming": False,
    }
    values.update(changes)
    return ResponsePolicy(**values)


def json_definition(handler=None, authorizer=allow, **changes):
    async def default_handler(request, send):
        body = json.dumps({"accepted": request.value.name}, separators=(",", ":")).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": body})

    values = {
        "route_id": "TEST_JSON",
        "method": "POST",
        "path": "/test/json",
        "handler": handler or default_handler,
        "authorizer": authorizer,
        "request_model": MutationPayload,
        "content_policy": ContentPolicy.JSON,
        "resource_profile": RouteResourceProfile(
            route_id="TEST_JSON",
            request_body_limit=1024,
            request_deadline_seconds=30,
            response_body_limit=1024,
        ),
        "response_policy": response_policy(),
    }
    values.update(changes)
    return RouteDefinition(**values)


def multipart_definition(handler=None, *, validator=None, authorizer=allow, **changes):
    async def default_validator(scope, receive):
        chunks = []
        while True:
            message = await receive()
            chunks.append(message["body"])
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

    async def default_handler(request, send):
        body = json.dumps({"acceptedBytes": len(request.value)}, separators=(",", ":")).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": body})

    values = {
        "route_id": "TEST_MULTIPART",
        "method": "POST",
        "path": "/test/multipart",
        "handler": handler or default_handler,
        "authorizer": authorizer,
        "request_model": None,
        "artifact_validator": validator or default_validator,
        "content_policy": ContentPolicy.MULTIPART,
        "resource_profile": RouteResourceProfile(
            route_id="TEST_MULTIPART",
            request_body_limit=1024 * 1024,
            request_deadline_seconds=30,
            stream_request=True,
            response_body_limit=1024,
            multipart=MultipartPolicy(
                max_parts=16,
                max_fields=16,
                max_files=1,
                max_field_bytes=65_536,
                max_file_bytes=3,
            ),
        ),
        "response_policy": response_policy(),
    }
    values.update(changes)
    return RouteDefinition(**values)


def export_definition(handler=None, **changes):
    async def default_handler(request, send):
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
        await send({"type": "http.response.body", "body": b"te", "more_body": True})
        await send({"type": "http.response.body", "body": b"st"})

    values = {
        "route_id": "TEST_EXPORT",
        "method": "GET",
        "path": "/test/export",
        "handler": handler or default_handler,
        "authorizer": allow,
        "request_model": None,
        "content_policy": ContentPolicy.NONE,
        "resource_profile": RouteResourceProfile(
            route_id="TEST_EXPORT",
            request_body_limit=1024,
            request_deadline_seconds=120,
            response_stream_limit=1024,
            response_body_limit=1024,
        ),
        "response_policy": response_policy(
            content_type=b"application/octet-stream",
            max_bytes=1024,
            streaming=True,
        ),
    }
    values.update(changes)
    return RouteDefinition(**values)


def websocket_definition(handler=None):
    grant = ReadGrant(
        "TEST_LIVE_STATE",
        "test-resource",
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000002",
        "00000000-0000-4000-8000-000000000003",
    )

    async def default_handler(scope, receive, send):
        await send({"type": "websocket.accept"})
        event = {
            "routeId": grant.route_id,
            "resourceId": grant.resource_id,
            "worldId": grant.world_id,
            "runId": grant.run_id,
            "epochId": grant.epoch_id,
            "payload": {"ok": True},
        }
        await send({"type": "websocket.send", "text": json.dumps(event)})
        await send({"type": "websocket.close", "code": 1000})

    return WebSocketRouteDefinition("/test/live", grant, handler or default_handler)


def make_stack(registry, job_budget=None, clock=None):
    store = SessionStore()
    options = {} if clock is None else {"clock": clock}
    app = secure_application(
        build_registered_browser_app(store, registry, job_budget=job_budget),
        resource_profiles=registry.resource_policy(),
        **options,
    )
    return store, app


def credentials(store, app):
    _, cookie = bootstrap(store, app)
    status, _, body = authorised_get(app, cookie, "/api/v1/session/csrf")
    assert status == 200
    return cookie, response_json(body)["csrfToken"]


def mutation(app, cookie, csrf, path, body, content_type, *, csrf_value=None):
    headers = [
        (b"host", HOST),
        (b"cookie", cookie.encode()),
        (b"origin", ORIGIN),
        (b"sec-fetch-site", b"same-origin"),
        (b"content-type", content_type),
        (b"x-collatral-csrf", (csrf_value or csrf).encode()),
    ]
    return drive(app, "POST", path, headers, body)


def valid_json():
    return json.dumps({"name": "ok"}, separators=(",", ":")).encode()


def test_duplicate_wildcard_reserved_and_mismatched_registrations_fail_closed():
    definition = json_definition()
    registry = RouteRegistry([definition])
    with pytest.raises(SecurityConfigError):
        registry.register(definition)
    for path in ["/test/*", "/test/{id}", "/api/v1/session/bootstrap", "relative"]:
        with pytest.raises(SecurityConfigError):
            json_definition(path=path)
    with pytest.raises(SecurityConfigError):
        json_definition(resource_profile=RouteResourceProfile(route_id="OTHER_ROUTE"))
    with pytest.raises(SecurityConfigError):
        json_definition(request_model=None)
    with pytest.raises(SecurityConfigError):
        multipart_definition(
            resource_profile=RouteResourceProfile(
                route_id="TEST_MULTIPART",
                stream_request=False,
                multipart=None,
            )
        )


def test_frozen_registry_and_websocket_registration_reject_late_or_ambiguous_routes():
    websocket = websocket_definition()
    grant = websocket.grant
    registry = RouteRegistry(websocket_definitions=[websocket])
    with pytest.raises(SecurityConfigError):
        registry.register_websocket(websocket)
    with pytest.raises(SecurityConfigError):
        WebSocketRouteDefinition("/test/*", grant, websocket.handler)
    registry.freeze()
    with pytest.raises(SecurityConfigError):
        registry.register(json_definition(path="/test/late"))
    context = WebSocketSecurityContext(SessionStore(), routes=registry.websocket_routes)
    assert context.routes == {"/test/live": grant}
    with pytest.raises(TypeError):
        context.routes["/test/late"] = grant
    assert registry.websocket_routes == {"/test/live": grant}


def test_json_route_enforces_schema_and_preserves_valid_effects():
    effects = []

    async def handler(request, send):
        effects.append(request.value.name)
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"accepted":true}'})

    store, app = make_stack(RouteRegistry([json_definition(handler)]))
    cookie, csrf = credentials(store, app)
    status, _, body = mutation(app, cookie, csrf, "/test/json", valid_json(), b"application/json")
    assert status == 200
    assert response_json(body) == {"accepted": True}
    assert effects == ["ok"]

    status, _, body = mutation(
        app,
        cookie,
        csrf,
        "/test/json",
        b'{"name":"bad","extra":true}',
        b"application/json",
    )
    assert status == 422
    assert response_json(body)["error"]["code"] == "REQUEST_SCHEMA_REJECTED"
    assert effects == ["ok"]


def test_json_route_denies_authorizer_csrf_and_content_type_without_effects():
    calls = []

    async def handler(request, send):
        calls.append("handler")

    store, app = make_stack(RouteRegistry([json_definition(handler)]))
    cookie, csrf = credentials(store, app)
    for headers in [
        {"csrf_value": "wrong"},
        {"content_type": b"text/plain"},
    ]:
        values = {
            "path": "/test/json",
            "body": valid_json(),
            "content_type": b"application/json",
        }
        values.update(headers)
        status, _, _ = mutation(app, cookie, csrf, **values)
        assert status in {403, 415}
    assert calls == []

    denied_store, denied_app = make_stack(
        RouteRegistry([json_definition(handler, authorizer=deny)])
    )
    denied_cookie, denied_csrf = credentials(denied_store, denied_app)
    status, _, body = mutation(
        denied_app,
        denied_cookie,
        denied_csrf,
        "/test/json",
        valid_json(),
        b"application/json",
    )
    assert status == 403
    assert response_json(body)["error"]["code"] == "REQUEST_REJECTED"
    assert calls == []


def test_route_profile_is_bound_before_outer_body_accounting():
    calls = []

    async def handler(request, send):
        calls.append("handler")

    profile = RouteResourceProfile(
        route_id="TEST_JSON",
        request_body_limit=4,
        response_body_limit=1024,
    )
    store, app = make_stack(RouteRegistry([json_definition(handler, resource_profile=profile)]))
    cookie, csrf = credentials(store, app)
    status, _, body = mutation(app, cookie, csrf, "/test/json", valid_json(), b"application/json")
    assert status == 413
    assert response_json(body)["error"]["code"] == "BODY_TOO_LARGE"
    assert calls == []


def test_multipart_route_accepts_only_its_content_policy_and_requires_final_input():
    effects = []

    async def handler(request, send):
        effects.append(request.value)
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"accepted":true}'})

    store, app = make_stack(RouteRegistry([multipart_definition(handler)]))
    cookie, csrf = credentials(store, app)
    content_type = b'multipart/form-data; boundary="abc123"'
    status, _, _ = mutation(app, cookie, csrf, "/test/multipart", VALID, content_type)
    assert status == 200
    assert effects == [VALID]

    effects.clear()
    status, _, body = mutation(app, cookie, csrf, "/test/multipart", VALID[:-4], content_type)
    assert status == 400
    assert response_json(body)["error"]["code"] == "MULTIPART_TRUNCATED"
    assert effects == []

    status, _, body = mutation(app, cookie, csrf, "/test/multipart", VALID, b"application/json")
    assert response_json(body)["error"]["code"] == "CONTENT_TYPE_REJECTED"
    assert status == 415
    assert effects == []

    async def ignores_body(request, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"accepted":true}'})

    async def ignores_validator(scope, receive):
        return None

    ignored_store, ignored_app = make_stack(
        RouteRegistry([multipart_definition(ignores_body, validator=ignores_validator)])
    )
    ignored_cookie, ignored_csrf = credentials(ignored_store, ignored_app)
    status, _, body = mutation(
        ignored_app,
        ignored_cookie,
        ignored_csrf,
        "/test/multipart",
        VALID,
        content_type,
    )
    assert status == 400
    assert response_json(body)["error"]["code"] == "REQUEST_TRUNCATED"


def test_export_route_requires_session_and_streams_the_exact_bounded_response():
    effects = []

    async def handler(request, send):
        effects.append("served")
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
        await send({"type": "http.response.body", "body": b"te", "more_body": True})
        await send({"type": "http.response.body", "body": b"st"})

    definition = export_definition(handler)
    store, app = make_stack(RouteRegistry([definition]))
    status, _, body = drive(app, "GET", "/test/export", [(b"host", HOST)])
    assert response_json(body)["error"]["code"] == "SESSION_REQUIRED"
    assert status == 401
    assert effects == []

    cookie, _ = credentials(store, app)
    status, headers, body = authorised_get(app, cookie, "/test/export")
    assert status == 200
    assert (b"content-type", b"application/octet-stream") in headers
    assert body == b"test"
    assert effects == ["served"]

    async def oversized(request, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/octet-stream"),
                    (b"content-length", b"5"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"12345"})

    small = replace(
        definition.resource_profile,
        response_stream_limit=4,
        response_body_limit=4,
    )
    limited = replace(
        definition,
        handler=oversized,
        resource_profile=small,
        response_policy=response_policy(
            content_type=b"application/octet-stream",
            max_bytes=4,
            streaming=True,
        ),
    )
    limited_store, limited_app = make_stack(RouteRegistry([limited]))
    limited_cookie, _ = credentials(limited_store, limited_app)
    status, _, body = authorised_get(limited_app, limited_cookie, "/test/export")
    assert status == 500
    assert response_json(body)["error"]["code"] == "INTERNAL_ERROR"


def test_options_preflight_and_forwarded_spoofing_have_no_route_effect():
    effects = []

    async def handler(request, send):
        effects.append(request.value.name)
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"accepted":true}'})

    store, app = make_stack(RouteRegistry([json_definition(handler)]))
    preflight_headers = [
        (b"host", HOST),
        (b"origin", ORIGIN),
        (b"access-control-request-method", b"POST"),
        (b"access-control-request-headers", b"x-collatral-csrf"),
    ]
    status, headers, _ = drive(app, "OPTIONS", "/test/json", preflight_headers)
    assert status == 401
    assert all(name.lower() != b"access-control-allow-origin" for name, _ in headers)
    assert effects == []

    cookie, csrf = credentials(store, app)
    status, _, _ = drive(
        app,
        "POST",
        "/test/json",
        [
            (b"host", HOST),
            (b"cookie", cookie.encode()),
            (b"origin", ORIGIN),
            (b"sec-fetch-site", b"same-origin"),
            (b"content-type", b"application/json"),
            (b"x-collatral-csrf", csrf.encode()),
            (b"forwarded", b"host=attacker.invalid"),
            (b"x-forwarded-host", b"attacker.invalid"),
            (b"x-forwarded-proto", b"https"),
            (b"x-forwarded-for", b"203.0.113.1"),
        ],
        valid_json(),
    )
    assert status == 200
    assert effects == ["ok"]


def test_wrong_method_on_registered_path_is_rejected_without_handler_effect():
    calls = []

    async def handler(request, send):
        calls.append("handler")

    store, app = make_stack(RouteRegistry([json_definition(handler)]))
    cookie, _ = credentials(store, app)
    status, _, body = authorised_get(app, cookie, "/test/json")
    assert status == 405
    assert response_json(body)["error"]["code"] == "METHOD_NOT_ALLOWED"
    assert calls == []


def test_streaming_multipart_route_streams_only_after_validated_input():
    effects = []

    async def handler(request, send):
        effects.append("handler")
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
        await send({"type": "http.response.body", "body": b"te", "more_body": True})
        await send({"type": "http.response.body", "body": b"st"})

    definition = multipart_definition()
    streamed = replace(
        definition,
        handler=handler,
        resource_profile=replace(
            definition.resource_profile,
            response_stream_limit=1024,
            response_body_limit=1024,
        ),
        response_policy=response_policy(
            content_type=b"application/octet-stream",
            max_bytes=1024,
            streaming=True,
        ),
    )
    store, app = make_stack(RouteRegistry([streamed]))
    cookie, csrf = credentials(store, app)
    status, _, body = mutation(
        app,
        cookie,
        csrf,
        "/test/multipart",
        VALID,
        b'multipart/form-data; boundary="abc123"',
    )
    assert status == 200
    assert body == b"test"
    assert effects == ["handler"]

    effects.clear()
    status, _, body = mutation(
        app,
        cookie,
        csrf,
        "/test/multipart",
        VALID[:-4],
        b'multipart/form-data; boundary="abc123"',
    )
    assert status == 400
    assert response_json(body)["error"]["code"] == "MULTIPART_TRUNCATED"
    assert body != b"test"
    assert effects == []

    async def ignoring_validator(scope, receive):
        return None

    ignored = replace(streamed, artifact_validator=ignoring_validator)
    ignored_store, ignored_app = make_stack(RouteRegistry([ignored]))
    ignored_cookie, ignored_csrf = credentials(ignored_store, ignored_app)
    status, _, body = mutation(
        ignored_app,
        ignored_cookie,
        ignored_csrf,
        "/test/multipart",
        VALID,
        b'multipart/form-data; boundary="abc123"',
    )
    assert status == 400
    assert response_json(body)["error"]["code"] == "REQUEST_TRUNCATED"
    assert body != b"test"
    assert effects == []


def test_resource_profile_types_and_ordinary_json_caps_are_validated_at_startup():
    with pytest.raises(ValueError):
        RouteResourceProfile(route_id="TEST_JSON", stream_request="yes")
    with pytest.raises(ValueError):
        RouteResourceProfile(route_id="TEST_MULTIPART", stream_request=True, multipart=object())
    with pytest.raises(SecurityConfigError):
        json_definition(
            resource_profile=RouteResourceProfile(
                route_id="TEST_JSON",
                request_body_limit=2 * 1024 * 1024,
                request_deadline_seconds=120,
            )
        )


def test_malformed_multipart_is_rejected_before_authorizer_or_handler():
    calls = []

    async def denying(scope, value):
        calls.append("authorizer")
        return False

    async def handler(request, send):
        calls.append("handler")

    store, app = make_stack(RouteRegistry([multipart_definition(handler, authorizer=denying)]))
    cookie, csrf = credentials(store, app)
    status, _, body = mutation(
        app,
        cookie,
        csrf,
        "/test/multipart",
        VALID[:-4],
        b'multipart/form-data; boundary="abc123"',
    )
    assert status == 400
    assert response_json(body)["error"]["code"] == "MULTIPART_TRUNCATED"
    assert calls == []
