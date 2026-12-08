"""Minimal same-origin browser application."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, Request
from pydantic import BaseModel, ConfigDict, Field
from starlette.responses import Response

from backend.security.bounded_json import JsonRejection, decode_json
from backend.security.headers import (
    build_error_response,
    build_session_cookie,
    clear_session_cookie,
)
from backend.security.launch import SecurityConfigError
from backend.security.middleware import RequestRejection
from backend.security.sessions import AuthorizedSession, SessionStore


class BootstrapPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bootstrapToken: str = Field(
        min_length=43,
        max_length=43,
        pattern="^[A-Za-z0-9_-]+$",
    )


class EmptyPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _load_asset(name: str) -> bytes:
    content = (Path(__file__).with_name("static") / name).read_bytes()
    if not 1 <= len(content) <= 65_536:
        raise SecurityConfigError("STATIC_ASSET_UNSUPPORTED")
    return content


_ASSETS = {
    "/": (_load_asset("index.html"), "text/html; charset=utf-8"),
    "/static/bootstrap.js": (
        _load_asset("bootstrap.js"),
        "text/javascript; charset=utf-8",
    ),
    "/static/app.css": (_load_asset("app.css"), "text/css; charset=utf-8"),
}


def _json_response(payload: object, *, cookie: bytes | None = None) -> Response:
    body = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
    headers = {"set-cookie": cookie.decode("ascii")} if cookie is not None else None
    return Response(content=body, media_type="application/json", headers=headers)


def _decode(body: bytes, model: type[BaseModel]) -> BaseModel:
    try:
        return decode_json(body, model)
    except JsonRejection as rejection:
        status = 400
        if rejection.code == "REQUEST_SCHEMA_REJECTED":
            status = 422
        elif rejection.code == "JSON_LIMIT_EXCEEDED":
            status = 413
        raise RequestRejection(status, rejection.code) from None


def _authorised(request: Request) -> AuthorizedSession:
    session = request.scope.get("collatral.session")
    if not isinstance(session, AuthorizedSession):
        raise RequestRejection(500, "SECURITY_CONFIG_UNSUPPORTED")
    return session


def create_browser_app(store: SessionStore) -> FastAPI:
    app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        redirect_slashes=False,
    )

    @app.exception_handler(RequestRejection)
    async def rejected_request(request: Request, rejection: RequestRejection) -> Response:
        response = build_error_response(
            rejection.status,
            rejection.code,
            method=request.method,
        )
        return Response(
            content=response.body,
            status_code=response.status,
            media_type="application/json",
        )

    @app.get("/", include_in_schema=False)
    async def index() -> Response:
        content, media_type = _ASSETS["/"]
        return Response(content=content, media_type=media_type)

    @app.get("/static/bootstrap.js", include_in_schema=False)
    async def bootstrap_script() -> Response:
        content, media_type = _ASSETS["/static/bootstrap.js"]
        return Response(content=content, media_type=media_type)

    @app.get("/static/app.css", include_in_schema=False)
    async def stylesheet() -> Response:
        content, media_type = _ASSETS["/static/app.css"]
        return Response(content=content, media_type=media_type)

    @app.post("/api/v1/session/bootstrap")
    async def bootstrap(request: Request) -> Response:
        body = await request.body()
        payload = _decode(body, BootstrapPayload)
        if not isinstance(payload, BootstrapPayload):
            raise RequestRejection(500, "SECURITY_CONFIG_UNSUPPORTED")
        issued = await store.consume_bootstrap(payload.bootstrapToken)
        cookie = build_session_cookie(issued.session_id, issued.cookie_max_age)
        return _json_response({"authenticated": True}, cookie=cookie)

    @app.get("/api/v1/session/status")
    async def session_status(request: Request) -> Response:
        _authorised(request)
        return _json_response({"authenticated": True})

    @app.get("/api/v1/session/csrf")
    async def csrf_token(request: Request) -> Response:
        session = _authorised(request)
        return _json_response({"csrfToken": session.csrf_token})

    @app.post("/api/v1/session/logout")
    async def logout(request: Request) -> Response:
        body = await request.body()
        _decode(body, EmptyPayload)
        _authorised(request)
        session_id = request.scope.get("collatral.session_id")
        if not isinstance(session_id, str):
            raise RequestRejection(500, "SECURITY_CONFIG_UNSUPPORTED")
        await store.logout(session_id)
        return _json_response({"authenticated": False}, cookie=clear_session_cookie())

    @app.get("/openapi.json", include_in_schema=False)
    async def guarded_openapi(request: Request) -> Response:
        _authorised(request)
        return _json_response(app.openapi())

    return app
