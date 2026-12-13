import asyncio
import json

import pytest
from test_browser_app import HOST, ORIGIN, response_json
from test_multipart import VALID
from test_route_registration import (
    credentials,
    json_definition,
    make_stack,
    multipart_definition,
    mutation,
    valid_json,
)

from backend.security.registration import RouteRegistry
from backend.security.resources import JobBudget


def test_registered_artifact_handler_uses_one_shot_commit_barrier():
    effects = []

    async def handler(request, send):
        request.commit(lambda: effects.append(request.value))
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
    status, _, _ = mutation(
        app,
        cookie,
        csrf,
        "/test/multipart",
        VALID,
        b'multipart/form-data; boundary="abc123"',
    )
    assert status == 200
    assert effects == [VALID]


def test_second_registered_commit_fails_without_a_second_effect():
    effects = []

    async def handler(request, send):
        request.commit(lambda: effects.append("first"))
        request.commit(lambda: effects.append("second"))

    store, app = make_stack(RouteRegistry([multipart_definition(handler)]))
    cookie, csrf = credentials(store, app)
    status, _, body = mutation(
        app,
        cookie,
        csrf,
        "/test/multipart",
        VALID,
        b'multipart/form-data; boundary="abc123"',
    )
    assert status == 409
    assert response_json(body)["error"]["code"] == "ALREADY_COMMITTED"
    assert effects == ["first"]


def test_registered_async_preparation_finishes_before_synchronous_commit():
    effects = []

    async def handler(request, send):
        async def prepare():
            await asyncio.sleep(0)
            effects.append("prepared")

        await prepare()
        request.commit(lambda: effects.append("committed"))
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
    status, _, _ = mutation(
        app,
        cookie,
        csrf,
        "/test/multipart",
        VALID,
        b'multipart/form-data; boundary="abc123"',
    )
    assert status == 200
    assert effects == ["prepared", "committed"]


def test_registered_commit_rejects_an_async_effect_without_running_it():
    effects = []

    async def handler(request, send):
        async def effect():
            effects.append("async-effect")

        request.commit(effect)

    store, app = make_stack(RouteRegistry([multipart_definition(handler)]))
    cookie, csrf = credentials(store, app)
    status, _, body = mutation(
        app,
        cookie,
        csrf,
        "/test/multipart",
        VALID,
        b'multipart/form-data; boundary="abc123"',
    )
    assert status == 409
    assert response_json(body)["error"]["code"] == "ASYNC_EFFECT_UNSUPPORTED"
    assert effects == []


async def drive_async(app, method, path, headers, body):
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

    async def receive():
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    await app(scope, receive, send)
    start = next(message for message in sent if message["type"] == "http.response.start")
    response_body = b"".join(
        message.get("body", b"") for message in sent if message["type"] == "http.response.body"
    )
    return start["status"], response_body


def test_registered_jobs_enforce_session_limit_and_release_after_every_exit():
    active = []
    release = asyncio.Event()
    both_started = asyncio.Event()
    budget = JobBudget()

    async def handler(request, send):
        active.append("started")
        if len(active) == 2:
            both_started.set()
        await release.wait()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"accepted":true}'})

    registry = RouteRegistry([json_definition(handler)])
    store, app = make_stack(registry, job_budget=budget)
    cookie, csrf = credentials(store, app)
    headers = [
        (b"host", HOST),
        (b"cookie", cookie.encode()),
        (b"origin", ORIGIN),
        (b"sec-fetch-site", b"same-origin"),
        (b"content-type", b"application/json"),
        (b"x-collatral-csrf", csrf.encode()),
    ]

    async def scenario():
        first_two = [
            asyncio.create_task(drive_async(app, "POST", "/test/json", headers, valid_json()))
            for _ in range(2)
        ]
        await asyncio.wait_for(both_started.wait(), timeout=2)
        third_status, third_body = await drive_async(
            app, "POST", "/test/json", headers, valid_json()
        )
        assert third_status == 429
        assert json.loads(third_body)["error"]["code"] == "SESSION_JOB_LIMIT_REACHED"
        assert budget.active_total == 2
        release.set()
        results = await asyncio.gather(*first_two)
        assert [status for status, _ in results] == [200, 200]
        assert budget.active_total == 0

        retry_status, _ = await drive_async(app, "POST", "/test/json", headers, valid_json())
        assert retry_status == 200
        assert budget.active_total == 0

    asyncio.run(scenario())


def test_job_lease_releases_after_handler_exception_and_response_failure():
    for invalid_response in (False, True):
        budget = JobBudget()

        async def handler(request, send, invalid_response=invalid_response):
            if invalid_response:
                await send({"type": "http.response.body", "body": b"invalid"})
            raise RuntimeError("dummy handler failure")

        store, app = make_stack(RouteRegistry([json_definition(handler)]), job_budget=budget)
        cookie, csrf = credentials(store, app)
        headers = [
            (b"host", HOST),
            (b"cookie", cookie.encode()),
            (b"origin", ORIGIN),
            (b"sec-fetch-site", b"same-origin"),
            (b"content-type", b"application/json"),
            (b"x-collatral-csrf", csrf.encode()),
        ]
        status, body = asyncio.run(drive_async(app, "POST", "/test/json", headers, valid_json()))
        assert status == 500
        assert json.loads(body)["error"]["code"] == "INTERNAL_ERROR"
        assert budget.active_total == 0
        replacement = budget.acquire("session-a")
        replacement.release()


def test_job_lease_releases_after_cancellation():
    budget = JobBudget()
    started = asyncio.Event()

    async def handler(request, send):
        started.set()
        await asyncio.Event().wait()

    store, app = make_stack(RouteRegistry([json_definition(handler)]), job_budget=budget)
    cookie, csrf = credentials(store, app)
    headers = [
        (b"host", HOST),
        (b"cookie", cookie.encode()),
        (b"origin", ORIGIN),
        (b"sec-fetch-site", b"same-origin"),
        (b"content-type", b"application/json"),
        (b"x-collatral-csrf", csrf.encode()),
    ]

    async def scenario():
        task = asyncio.create_task(drive_async(app, "POST", "/test/json", headers, valid_json()))
        await asyncio.wait_for(started.wait(), timeout=2)
        assert budget.active_total == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert budget.active_total == 0
        replacement = budget.acquire("session-a")
        replacement.release()

    asyncio.run(scenario())
