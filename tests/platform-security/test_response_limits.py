import json

import pytest
from test_middleware import drive, request_messages, response_parts, scope

from backend.security.middleware import (
    RouteResourcePolicy,
    RouteResourceProfile,
    secure_application,
)


def finite_app(body):
    async def app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/octet-stream")],
            }
        )
        await send({"type": "http.response.body", "body": body})

    return app


def exercise(app, profiles=None):
    messages = drive(
        secure_application(app, resource_profiles=profiles),
        scope(),
        request_messages(),
    )
    return response_parts(messages)


def test_default_finite_response_limit_is_exactly_one_mib():
    exact = 1024 * 1024
    status, _, body = exercise(finite_app(b"x" * exact))
    assert status == 200
    assert body == b"x" * exact

    status, _, body = exercise(finite_app(b"x" * (exact + 1)))
    assert status == 500
    assert json.loads(body)["error"]["code"] == "INTERNAL_ERROR"


def test_custom_finite_limit_checks_boundary_and_boundary_plus_one():
    profiles = RouteResourcePolicy(
        default_profile=RouteResourceProfile(
            route_id="TEST_LIMIT",
            response_body_limit=4,
        )
    )
    status, _, body = exercise(finite_app(b"1234"), profiles)
    assert status == 200
    assert body == b"1234"

    status, _, body = exercise(finite_app(b"12345"), profiles)
    assert status == 500
    assert json.loads(body)["error"]["code"] == "INTERNAL_ERROR"


def test_export_limit_is_explicit_and_cannot_exceed_250_mib():
    maximum = 250 * 1024 * 1024
    profile = RouteResourceProfile(
        route_id="TEST_EXPORT",
        response_body_limit=maximum,
        response_stream_limit=maximum,
    )
    assert profile.response_body_limit == maximum
    with pytest.raises(ValueError):
        RouteResourceProfile(route_id="TEST_EXPORT", response_body_limit=maximum + 1)


@pytest.mark.parametrize("limit", [True, 0, -1, 1.5, None])
def test_response_byte_limit_rejects_invalid_values(limit):
    with pytest.raises(ValueError):
        RouteResourceProfile(route_id="TEST_LIMIT", response_body_limit=limit)
