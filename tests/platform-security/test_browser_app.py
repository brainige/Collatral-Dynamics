import asyncio
import json
from unittest.mock import patch

import pytest

from backend.security import middleware
from backend.security.browser import create_browser_app
from backend.security.middleware import secure_application
from backend.security.sessions import SessionGuard, SessionStore

HOST = b"127.0.0.1:49153"
ORIGIN = b"http://127.0.0.1:49153"


def drive(app, method="GET", path="/", headers=(), body=b""):
    messages = [{"type": "http.request", "body": body, "more_body": False}]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": list(headers),
        "client": ("127.0.0.1", 49152),
        "server": ("127.0.0.1", 49153),
    }
    sent = []

    async def run():
        async def receive():
            if messages:
                return messages.pop(0)
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        await app(scope, receive, send)

    asyncio.run(run())
    start = next(message for message in sent if message["type"] == "http.response.start")
    response_body = b"".join(
        message.get("body", b"") for message in sent if message["type"] == "http.response.body"
    )
    return start["status"], start["headers"], response_body


def header_values(headers, name):
    return [value for key, value in headers if key.lower() == name.encode()]


def response_json(body):
    return json.loads(body)


def make_stack(store=None):
    selected = store or SessionStore()
    app = secure_application(SessionGuard(create_browser_app(selected), selected))
    return selected, app


def bootstrap(store, app):
    token = store.issue_bootstrap()
    status, headers, body = drive(
        app,
        "POST",
        "/api/v1/session/bootstrap",
        [
            (b"host", HOST),
            (b"origin", ORIGIN),
            (b"sec-fetch-site", b"same-origin"),
            (b"content-type", b"application/json"),
        ],
        json.dumps({"bootstrapToken": token}).encode(),
    )
    assert status == 200
    assert token not in body.decode()
    cookies = header_values(headers, "set-cookie")
    assert len(cookies) == 1
    cookie = cookies[0].decode()
    assert token not in cookie
    assert "; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=" in cookie
    assert "; Domain=" not in cookie
    return token, cookie.split(";", 1)[0]


def authorised_get(app, cookie, path, fetch_site=b"same-origin"):
    headers = [(b"host", HOST), (b"cookie", cookie.encode())]
    if fetch_site is not None:
        headers.append((b"sec-fetch-site", fetch_site))
    return drive(app, "GET", path, headers)


def test_public_bootstrap_page_uses_only_external_assets():
    _, app = make_stack()
    status, headers, body = drive(
        app,
        headers=[
            (b"host", HOST),
            (b"sec-fetch-site", b"none"),
            (b"sec-fetch-mode", b"navigate"),
            (b"sec-fetch-dest", b"document"),
        ],
    )
    assert status == 200
    assert b"text/html" in header_values(headers, "content-type")[0]
    assert b'<script src="/static/bootstrap.js" defer></script>' in body
    assert b"<script>" not in body
    assert b"<style>" not in body
    assert b"style=" not in body
    assert b" on" not in body


@pytest.mark.parametrize(
    "asset,content_type",
    [
        ("/static/bootstrap.js", b"text/javascript"),
        ("/static/app.css", b"text/css"),
    ],
)
def test_static_assets_are_finite_same_origin_and_inert(asset, content_type):
    _, app = make_stack()
    status, headers, body = drive(
        app,
        "GET",
        asset,
        [(b"host", HOST), (b"sec-fetch-site", b"same-origin")],
    )
    assert status == 200
    assert content_type in header_values(headers, "content-type")[0]
    assert header_values(headers, "content-length") == [str(len(body)).encode()]
    assert b"localStorage" not in body
    assert b"sessionStorage" not in body
    assert b"document.cookie" not in body
    assert b"innerHTML" not in body
    # Reject active script constructs in served assets.
    assert b"eval(" not in body


def test_bootstrap_script_handles_same_tab_fragment_links():
    _, app = make_stack()
    status, _, body = drive(
        app,
        "GET",
        "/static/bootstrap.js",
        [(b"host", HOST), (b"sec-fetch-site", b"same-origin")],
    )
    assert status == 200
    assert b'addEventListener("hashchange"' in body
    assert body.count(b"history.replaceState") >= 2


@pytest.mark.parametrize(
    "headers,expected_status,expected_code",
    [
        ([(b"host", b"example.com")], 400, "HOST_REJECTED"),
        ([(b"host", HOST), (b"origin", b"null")], 403, "ORIGIN_REJECTED"),
        ([(b"host", HOST), (b"origin", b"https://example.com")], 403, "ORIGIN_REJECTED"),
        ([(b"host", HOST)], 403, "ORIGIN_REJECTED"),
        (
            [(b"host", HOST), (b"origin", ORIGIN), (b"sec-fetch-site", b"cross-site")],
            403,
            "FETCH_METADATA_REJECTED",
        ),
        (
            [(b"host", HOST), (b"origin", ORIGIN), (b"content-type", b"text/plain")],
            415,
            "CONTENT_TYPE_REJECTED",
        ),
    ],
)
def test_bootstrap_rejects_foreign_browser_context_without_creating_session(
    headers, expected_status, expected_code
):
    store, app = make_stack()
    token = store.issue_bootstrap()
    status, response_headers, body = drive(
        app,
        "POST",
        "/api/v1/session/bootstrap",
        headers,
        json.dumps({"bootstrapToken": token}).encode(),
    )
    assert status == expected_status
    assert response_json(body)["error"]["code"] == expected_code
    assert store.session_count == 0
    assert header_values(response_headers, "access-control-allow-origin") == []


def test_bootstrap_requires_exact_single_origin_header():
    store, app = make_stack()
    token = store.issue_bootstrap()
    status, _, body = drive(
        app,
        "POST",
        "/api/v1/session/bootstrap",
        [
            (b"host", HOST),
            (b"origin", ORIGIN),
            (b"origin", ORIGIN),
            (b"content-type", b"application/json"),
        ],
        json.dumps({"bootstrapToken": token}).encode(),
    )
    assert status == 403
    assert response_json(body)["error"]["code"] == "ORIGIN_REJECTED"
    assert store.session_count == 0


def test_bootstrap_rejects_duplicate_json_keys_and_unknown_fields():
    for body, expected_code in [
        (b'{"bootstrapToken":"a","bootstrapToken":"b"}', "DUPLICATE_JSON_KEY"),
        (b'{"bootstrapToken":"a","extra":true}', "REQUEST_SCHEMA_REJECTED"),
    ]:
        store, app = make_stack()
        store.issue_bootstrap()
        status, _, response_body = drive(
            app,
            "POST",
            "/api/v1/session/bootstrap",
            [(b"host", HOST), (b"origin", ORIGIN), (b"content-type", b"application/json")],
            body,
        )
        assert status in {400, 422}
        assert response_json(response_body)["error"]["code"] == expected_code
        assert store.session_count == 0


def test_bootstrap_replay_cannot_create_a_second_session():
    store, app = make_stack()
    token = store.issue_bootstrap()
    headers = [
        (b"host", HOST),
        (b"origin", ORIGIN),
        (b"content-type", b"application/json"),
    ]
    body = json.dumps({"bootstrapToken": token}).encode()
    first = drive(app, "POST", "/api/v1/session/bootstrap", headers, body)
    second = drive(app, "POST", "/api/v1/session/bootstrap", headers, body)
    assert first[0] == 200
    assert second[0] == 401
    assert response_json(second[2])["error"]["code"] == "SESSION_REQUIRED"
    assert store.session_count == 1


def test_protected_routes_require_a_valid_session_cookie():
    _, app = make_stack()
    for path in ["/api/v1/session/status", "/api/v1/session/csrf", "/openapi.json", "/docs"]:
        status, _, body = drive(app, "GET", path, [(b"host", HOST)])
        assert status == 401
        assert response_json(body)["error"]["code"] == "SESSION_REQUIRED"


def test_valid_session_reads_status_and_openapi_but_interactive_docs_are_disabled():
    store, app = make_stack()
    _, cookie = bootstrap(store, app)

    status, _, body = authorised_get(app, cookie, "/api/v1/session/status")
    assert status == 200
    assert response_json(body) == {"authenticated": True}

    status, _, body = authorised_get(app, cookie, "/openapi.json")
    assert status == 200
    assert response_json(body)["openapi"].startswith("3.")

    status, _, body = authorised_get(app, cookie, "/docs")
    assert status == 404
    assert response_json(body)["error"]["code"] == "ROUTE_NOT_FOUND"


@pytest.mark.parametrize("fetch_site", [b"cross-site", b"same-site", b"none"])
def test_safe_api_reads_reject_foreign_fetch_metadata(fetch_site):
    store, app = make_stack()
    _, cookie = bootstrap(store, app)
    status, _, body = authorised_get(app, cookie, "/api/v1/session/status", fetch_site)
    assert status == 403
    assert response_json(body)["error"]["code"] == "FETCH_METADATA_REJECTED"


def test_csrf_issue_is_idempotent_and_logout_requires_all_mutation_guards():
    store, app = make_stack()
    _, cookie = bootstrap(store, app)
    first = authorised_get(app, cookie, "/api/v1/session/csrf")
    second = authorised_get(app, cookie, "/api/v1/session/csrf")
    assert first[0] == second[0] == 200
    csrf = response_json(first[2])["csrfToken"]
    assert response_json(second[2])["csrfToken"] == csrf

    common = [(b"host", HOST), (b"cookie", cookie.encode())]
    mutation_common = [*common, (b"sec-fetch-site", b"same-origin")]
    rejection_cases = [
        ([], 403, "ORIGIN_REJECTED"),
        (
            [(b"origin", ORIGIN), (b"content-type", b"application/json")],
            403,
            "CSRF_REJECTED",
        ),
        (
            [
                (b"origin", ORIGIN),
                (b"content-type", b"application/json"),
                (b"x-collatral-csrf", b"wrong"),
            ],
            403,
            "CSRF_REJECTED",
        ),
        (
            [(b"content-type", b"application/json"), (b"x-collatral-csrf", csrf.encode())],
            403,
            "ORIGIN_REJECTED",
        ),
        (
            [(b"origin", ORIGIN), (b"x-collatral-csrf", b"wrong")],
            415,
            "CONTENT_TYPE_REJECTED",
        ),
    ]
    for extra, expected_status, expected_code in rejection_cases:
        status, _, body = drive(
            app,
            "POST",
            "/api/v1/session/logout",
            mutation_common + extra,
            b"{}",
        )
        assert status == expected_status
        assert response_json(body)["error"]["code"] == expected_code
        assert authorised_get(app, cookie, "/api/v1/session/status")[0] == 200

    status, headers, _ = drive(
        app,
        "POST",
        "/api/v1/session/logout",
        [
            *common,
            (b"origin", ORIGIN),
            (b"sec-fetch-site", b"same-origin"),
            (b"content-type", b"application/json"),
            (b"x-collatral-csrf", csrf.encode()),
        ],
        b"{}",
    )
    assert status == 200
    expired = header_values(headers, "set-cookie")[0].decode()
    assert expired.split("=", 1)[1].startswith(";")
    assert "Max-Age=0" in expired
    assert authorised_get(app, cookie, "/api/v1/session/status")[0] == 401


def test_get_logout_route_has_no_state_changing_effect():
    store, app = make_stack()
    _, cookie = bootstrap(store, app)
    status, _, _ = authorised_get(app, cookie, "/api/v1/session/logout")
    assert status == 405
    assert authorised_get(app, cookie, "/api/v1/session/status")[0] == 200


def test_cross_session_cookie_csrf_and_duplicate_cookie_are_rejected():
    first_store, first_app = make_stack()
    second_store, second_app = make_stack()
    _, first_cookie = bootstrap(first_store, first_app)
    _, second_cookie = bootstrap(second_store, second_app)

    assert authorised_get(second_app, first_cookie, "/api/v1/session/status")[0] == 401

    first_csrf_response = authorised_get(first_app, first_cookie, "/api/v1/session/csrf")
    first_csrf = response_json(first_csrf_response[2])["csrfToken"]
    status, _, body = drive(
        second_app,
        "POST",
        "/api/v1/session/logout",
        [
            (b"host", HOST),
            (b"cookie", second_cookie.encode()),
            (b"origin", ORIGIN),
            (b"sec-fetch-site", b"same-origin"),
            (b"content-type", b"application/json"),
            (b"x-collatral-csrf", first_csrf.encode()),
        ],
        b"{}",
    )
    assert status == 403
    assert response_json(body)["error"]["code"] == "CSRF_REJECTED"
    assert authorised_get(second_app, second_cookie, "/api/v1/session/status")[0] == 200

    duplicated = f"{second_cookie}; {second_cookie}"
    assert authorised_get(second_app, duplicated, "/api/v1/session/status")[0] == 401


def test_response_boundary_rejects_arbitrary_cookies():
    async def unsafe_cookie_app(_scope, _receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"set-cookie", b"unrelated=value; Path=/"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"{}", "more_body": False})

    status, headers, body = drive(secure_application(unsafe_cookie_app))
    assert status == 500
    assert response_json(body)["error"]["code"] == "INTERNAL_ERROR"
    assert header_values(headers, "set-cookie") == []


@pytest.mark.parametrize(
    "method,path,headers,expected_status,expected_code",
    [
        ("HEAD", "/", [(b"host", b"example.com")], 400, "HOST_REJECTED"),
        (
            "HEAD",
            "/",
            [(b"host", HOST), (b"sec-fetch-site", b"cross-site")],
            403,
            "FETCH_METADATA_REJECTED",
        ),
        ("X-FOO", "/", [(b"host", b"example.com")], 400, "HOST_REJECTED"),
    ],
)
def test_head_and_hyphenated_method_rejections_keep_specific_codes(
    method, path, headers, expected_status, expected_code
):
    _, app = make_stack()
    with patch(
        "backend.security.middleware.build_error_response",
        wraps=middleware.build_error_response,
    ) as builder:
        status, _, body = drive(app, method, path, headers)
    assert status == expected_status
    if method == "HEAD":
        assert body == b""
        assert builder.call_args_list[-1].args[1] == expected_code
    else:
        assert response_json(body)["error"]["code"] == expected_code


@pytest.mark.parametrize(
    "metadata",
    [
        (b"sec-fetch-site",),
        (b"sec-fetch-mode",),
        (b"sec-fetch-dest",),
        (b"sec-fetch-user",),
    ],
)
def test_duplicate_fetch_metadata_is_rejected(metadata):
    _, app = make_stack()
    name = metadata[0]
    value = b"same-origin" if name == b"sec-fetch-site" else b"navigate"
    status, _, body = drive(
        app,
        headers=[
            (b"host", HOST),
            (b"sec-fetch-site", b"same-origin"),
            (name, value),
            (name, value),
        ],
    )
    assert status == 403
    assert response_json(body)["error"]["code"] == "FETCH_METADATA_REJECTED"


def test_root_navigation_none_requires_a_real_document_navigation():
    _, app = make_stack()
    status, _, body = drive(
        app,
        headers=[(b"host", HOST), (b"sec-fetch-site", b"none"), (b"sec-fetch-mode", b"cors")],
    )
    assert status == 403
    assert response_json(body)["error"]["code"] == "FETCH_METADATA_REJECTED"


def test_every_response_has_security_headers_and_no_wildcard_cors():
    store, app = make_stack()
    _, cookie = bootstrap(store, app)
    for result in [
        drive(app, headers=[(b"host", HOST)]),
        authorised_get(app, cookie, "/api/v1/session/status"),
        authorised_get(app, cookie, "/missing"),
    ]:
        status, headers, _ = result
        assert status in {200, 404}
        assert header_values(headers, "cache-control") == [b"no-store"]
        assert header_values(headers, "x-content-type-options") == [b"nosniff"]
        assert header_values(headers, "access-control-allow-origin") == []
