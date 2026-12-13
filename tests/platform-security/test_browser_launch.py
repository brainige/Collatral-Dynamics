import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier, Lock

import pytest
from test_multipart import VALID
from test_route_registration import json_definition, multipart_definition, websocket_definition
from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

from backend.security.browser_launch import LocalBrowserLauncher
from backend.security.launch import LaunchPolicy, SecurityConfigError
from backend.security.middleware import RequestRejection, RouteResourceProfile
from backend.security.registration import RouteRegistry


async def request(port, method, path, headers=(), body=b""):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    lines = [f"{method} {path} HTTP/1.1".encode()]
    all_headers = [(b"host", f"127.0.0.1:{port}".encode()), *headers]
    if body:
        all_headers.append((b"content-length", str(len(body)).encode()))
    lines.extend(name + b": " + value for name, value in all_headers)
    writer.write(b"\r\n".join(lines) + b"\r\n\r\n" + body)
    await writer.drain()
    response = await reader.read()
    writer.close()
    await writer.wait_closed()
    head, response_body = response.split(b"\r\n\r\n", 1)
    header_lines = head.split(b"\r\n")
    status = int(header_lines[0].split(b" ", 2)[1])
    response_headers = []
    for line in header_lines[1:]:
        name, value = line.split(b":", 1)
        response_headers.append((name.lower(), value.strip()))
    return status, response_headers, response_body


def header_values(headers, name):
    return [value for key, value in headers if key == name.encode()]


async def bootstrap(port, bootstrap_value):
    return await request(
        port,
        "POST",
        "/api/v1/session/bootstrap",
        [
            (b"origin", f"http://127.0.0.1:{port}".encode()),
            (b"sec-fetch-site", b"same-origin"),
            (b"content-type", b"application/json"),
        ],
        json.dumps({"bootstrapToken": bootstrap_value}).encode(),
    )


def launch_token(url):
    scheme, remainder = url.split("://", 1)
    host, fragment = remainder.split("/#", 1)
    assert scheme == "http"
    assert host.startswith("127.0.0.1:")
    assert "?" not in url
    assert len(fragment) == 43
    return fragment


def test_real_loopback_bootstrap_and_new_session_recovery():
    opened = []
    launcher = LocalBrowserLauncher(opener=opened.append)

    async def scenario():
        await launcher.start(open_browser=False)
        try:
            port = launcher.port
            first_url = launcher.launch_url
            first_token = launch_token(first_url)
            assert first_token not in repr(launcher)
            assert opened == []

            status, headers, body = await bootstrap(port, first_token)
            assert status == 200
            assert first_token not in body.decode()
            cookie = header_values(headers, "set-cookie")[0].decode().split(";", 1)[0]
            status, _, _ = await request(
                port,
                "GET",
                "/api/v1/session/status",
                [(b"cookie", cookie.encode()), (b"sec-fetch-site", b"same-origin")],
            )
            assert status == 200

            launcher.open_new_session()
            assert len(opened) == 1
            second_token = launch_token(opened[0])
            assert second_token != first_token

            status, _, _ = await request(
                port,
                "GET",
                "/api/v1/session/status",
                [(b"cookie", cookie.encode()), (b"sec-fetch-site", b"same-origin")],
            )
            assert status == 401
            assert (await bootstrap(port, first_token))[0] == 401
            assert (await bootstrap(port, second_token))[0] == 200
            assert launcher.store.session_count == 1
        finally:
            await launcher.stop()

    asyncio.run(scenario())


def test_real_bootstrap_navigation_and_static_assets():
    opened = []
    launcher = LocalBrowserLauncher(opener=opened.append)

    async def scenario():
        await launcher.start()
        try:
            port = launcher.port
            assert len(opened) == 1
            launch_token(opened[0])
            status, headers, body = await request(
                port,
                "GET",
                "/",
                [
                    (b"sec-fetch-site", b"none"),
                    (b"sec-fetch-mode", b"navigate"),
                    (b"sec-fetch-dest", b"document"),
                ],
            )
            assert status == 200
            assert b'<script src="/static/bootstrap.js" defer></script>' in body
            assert header_values(headers, "content-security-policy")

            status, _, _ = await request(
                port,
                "GET",
                "/static/bootstrap.js",
                [(b"sec-fetch-site", b"none")],
            )
            assert status == 403
        finally:
            await launcher.stop()

    asyncio.run(scenario())


def test_real_foreign_origin_has_no_session_side_effect():
    launcher = LocalBrowserLauncher(opener=lambda _url: None)

    async def scenario():
        await launcher.start(open_browser=False)
        try:
            bootstrap_value = launch_token(launcher.launch_url)
            status, _, body = await request(
                launcher.port,
                "POST",
                "/api/v1/session/bootstrap",
                [
                    (b"origin", b"https://example.com"),
                    (b"content-type", b"application/json"),
                ],
                json.dumps({"bootstrapToken": bootstrap_value}).encode(),
            )
            assert status == 403
            assert json.loads(body)["error"]["code"] == "ORIGIN_REJECTED"
            assert launcher.store.session_count == 0
            assert (await bootstrap(launcher.port, bootstrap_value))[0] == 200
        finally:
            await launcher.stop()

    asyncio.run(scenario())


def test_stop_invalidates_session_and_new_session_requires_a_running_server():
    launcher = LocalBrowserLauncher(opener=lambda _url: None)
    with pytest.raises(SecurityConfigError):
        launcher.open_new_session()

    async def scenario():
        await launcher.start(open_browser=False)
        bootstrap_value = launch_token(launcher.launch_url)
        _, headers, _ = await bootstrap(launcher.port, bootstrap_value)
        cookie = header_values(headers, "set-cookie")[0].decode().split(";", 1)[0]
        session_id = cookie.split("=", 1)[1]
        await launcher.stop()
        with pytest.raises(RequestRejection):
            await launcher.store.authenticate(session_id)

    asyncio.run(scenario())


def test_concurrent_new_session_actions_leave_latest_opened_link_valid():
    opened = []
    opened_lock = Lock()

    def opener(url):
        with opened_lock:
            opened.append(url)

    launcher = LocalBrowserLauncher(opener=opener)

    async def scenario():
        await launcher.start(open_browser=False)
        try:
            barrier = Barrier(4)

            def open_link():
                barrier.wait(timeout=5)
                launcher.open_new_session()

            with ThreadPoolExecutor(max_workers=4) as executor:
                futures = [executor.submit(open_link) for _ in range(4)]
                for future in futures:
                    future.result(timeout=10)

            assert len(opened) == 4
            assert launcher.launch_url == opened[-1]
            statuses = []
            for url in opened:
                statuses.append((await bootstrap(launcher.port, launch_token(url)))[0])
            assert statuses == [401, 401, 401, 200]
        finally:
            await launcher.stop()

    asyncio.run(scenario())


@pytest.mark.parametrize("failure", [asyncio.CancelledError(), SystemExit(2)])
def test_start_base_exception_still_cleans_up(monkeypatch, failure):
    launcher = LocalBrowserLauncher(opener=lambda _url: None)
    stopped = []
    closed = []

    class FailedServer:
        async def start(self):
            raise failure

        async def stop(self):
            stopped.append(True)

    launcher._server = FailedServer()
    monkeypatch.setattr(launcher.store, "close", lambda: closed.append(True))

    async def scenario():
        with pytest.raises(type(failure)):
            await launcher.start(open_browser=False)

    asyncio.run(scenario())
    assert stopped == [True]
    assert closed == [True]


def test_stop_attempts_transport_cleanup_when_store_close_fails(monkeypatch):
    launcher = LocalBrowserLauncher(opener=lambda _url: None)
    stopped = []

    class CleanupServer:
        async def stop(self):
            stopped.append(True)

    launcher._server = CleanupServer()

    def fail_close():
        raise RuntimeError("close failed")

    monkeypatch.setattr(launcher.store, "close", fail_close)

    async def scenario():
        with pytest.raises(RuntimeError):
            await launcher.stop()

    asyncio.run(scenario())
    assert stopped == [True]


def test_real_launcher_preserves_registered_multipart_byte_and_deadline_profiles():
    base = multipart_definition()
    rules = replace(base.resource_profile.multipart, max_field_bytes=2 * 1024 * 1024)
    profile = RouteResourceProfile(
        route_id="TEST_MULTIPART",
        request_body_limit=3 * 1024 * 1024,
        request_deadline_seconds=120,
        stream_request=True,
        response_body_limit=1024,
        multipart=rules,
    )
    registry = RouteRegistry([multipart_definition(resource_profile=profile)])
    launcher = LocalBrowserLauncher(registry=registry, opener=lambda _url: None)
    large = VALID.replace(b"value", b"x" * (1024 * 1024 + 100), 1)
    assert len(large) > 1024 * 1024

    async def scenario():
        await launcher.start(open_browser=False)
        try:
            bootstrap_value = launch_token(launcher.launch_url)
            status, headers, _ = await bootstrap(launcher.port, bootstrap_value)
            assert status == 200
            cookie = header_values(headers, "set-cookie")[0].decode().split(";", 1)[0]
            status, _, csrf_body = await request(
                launcher.port,
                "GET",
                "/api/v1/session/csrf",
                [(b"cookie", cookie.encode()), (b"sec-fetch-site", b"same-origin")],
            )
            assert status == 200
            csrf = json.loads(csrf_body)["csrfToken"]
            status, _, response_body = await request(
                launcher.port,
                "POST",
                "/test/multipart",
                [
                    (b"cookie", cookie.encode()),
                    (b"origin", f"http://127.0.0.1:{launcher.port}".encode()),
                    (b"sec-fetch-site", b"same-origin"),
                    (b"content-type", b'multipart/form-data; boundary="abc123"'),
                    (b"x-collatral-csrf", csrf.encode()),
                ],
                large,
            )
            assert status == 200
            assert json.loads(response_body)["acceptedBytes"] == len(large)
            selected = launcher._server.config.resource_profiles.profile_for(
                {"method": "POST", "path": "/test/multipart"}
            )
            assert selected.request_body_limit == 3 * 1024 * 1024
            assert selected.request_deadline_seconds == 120
        finally:
            await launcher.stop()

    asyncio.run(scenario())


def test_real_launcher_preserves_lower_builtin_limits_with_a_nonempty_registry():
    registry = RouteRegistry([json_definition()])
    policy = LaunchPolicy(max_body_bytes=128, deadline_seconds=1)
    launcher = LocalBrowserLauncher(policy=policy, registry=registry, opener=lambda _url: None)

    async def scenario():
        await launcher.start(open_browser=False)
        try:
            bootstrap_value = launch_token(launcher.launch_url)
            body = json.dumps({"bootstrapToken": bootstrap_value, "padding": "x" * 200}).encode()
            status, _, response_body = await request(
                launcher.port,
                "POST",
                "/api/v1/session/bootstrap",
                [
                    (b"origin", f"http://127.0.0.1:{launcher.port}".encode()),
                    (b"sec-fetch-site", b"same-origin"),
                    (b"content-type", b"application/json"),
                ],
                body,
            )
            assert status == 413
            assert json.loads(response_body)["error"]["code"] == "BODY_TOO_LARGE"
            assert launcher.store.session_count == 0
            builtin = launcher._server.config.resource_profiles.profile_for(
                {"method": "GET", "path": "/api/v1/session/status"}
            )
            registered = launcher._server.config.resource_profiles.profile_for(
                {"method": "POST", "path": "/test/json"}
            )
            assert builtin.request_body_limit == 128
            assert builtin.request_deadline_seconds == 1
            assert registered.request_body_limit == 1024
            assert registered.request_deadline_seconds == 30
        finally:
            await launcher.stop()

    asyncio.run(scenario())


def test_real_launcher_dispatches_registered_websocket_and_rechecks_grant():
    definition = websocket_definition()
    registry = RouteRegistry(websocket_definitions=[definition])
    launcher = LocalBrowserLauncher(registry=registry, opener=lambda _url: None)

    async def scenario():
        await launcher.start(open_browser=False)
        try:
            bootstrap_value = launch_token(launcher.launch_url)
            status, headers, _ = await bootstrap(launcher.port, bootstrap_value)
            assert status == 200
            cookie = header_values(headers, "set-cookie")[0].decode().split(";", 1)[0]
            session_id = cookie.split("=", 1)[1]
            launcher.store.grant_read(session_id, definition.grant)
            uri = f"ws://127.0.0.1:{launcher.port}/test/live"
            origin = f"http://127.0.0.1:{launcher.port}"
            headers = {"Cookie": cookie, "Sec-Fetch-Site": "same-origin"}
            async with connect(uri, origin=origin, additional_headers=headers) as socket:
                event = json.loads(await socket.recv())
                assert event["routeId"] == definition.grant.route_id
                assert event["payload"] == {"ok": True}
                await socket.wait_closed()
                assert socket.close_code == 1000

            launcher.store.revoke_read(session_id, definition.grant)
            with pytest.raises(InvalidStatus) as caught:
                await connect(uri, origin=origin, additional_headers=headers)
            assert caught.value.response.status_code == 403
        finally:
            await launcher.stop()

    asyncio.run(scenario())
