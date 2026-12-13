"""Fail-closed registration for guarded HTTP and WebSocket routes."""

from __future__ import annotations

import inspect
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from pydantic import BaseModel
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.security.bounded_json import JsonRejection, decode_json
from backend.security.browser import create_browser_app
from backend.security.launch import SecurityConfigError
from backend.security.middleware import (
    RequestRejection,
    ResponseProtocolError,
    RouteResourcePolicy,
    RouteResourceProfile,
)
from backend.security.resources import JobBudget, PreCommitBarrier, ResourceRejection
from backend.security.sessions import SessionGuard, SessionStore
from backend.security.websocket import ReadGrant, WebSocketRejection

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_SUPPORTED_METHODS = _SAFE_METHODS | frozenset({"POST", "PUT", "PATCH", "DELETE"})
_RESERVED_PATHS = frozenset(
    {
        "/",
        "/static/bootstrap.js",
        "/static/app.css",
        "/api/v1/session/bootstrap",
        "/api/v1/session/status",
        "/api/v1/session/csrf",
        "/api/v1/session/logout",
        "/openapi.json",
        "/docs",
    }
)
_ALLOWED_RESPONSE_TYPES = frozenset(
    {
        b"application/json",
        b"application/octet-stream",
        b"text/plain; charset=utf-8",
    }
)
_BACKSLASH = chr(92)


def _check_path(path: Any) -> None:
    if (
        not isinstance(path, str)
        or not 1 <= len(path) <= 256
        or not path.startswith("/")
        or path in _RESERVED_PATHS
        or "//" in path
        or "%" in path
        or any(character in path for character in ("?", "#", "*", "{", "}", _BACKSLASH))
        or any(ord(character) < 33 or ord(character) > 126 for character in path)
        or any(segment in {".", ".."} for segment in path.split("/"))
    ):
        raise SecurityConfigError


def _check_route_id(route_id: Any) -> None:
    if not isinstance(route_id, str) or re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", route_id) is None:
        raise SecurityConfigError


def _check_scope_deadline(scope: Scope) -> None:
    deadline = scope.get("collatral.deadline")
    if deadline is None:
        raise ResponseProtocolError("Registered route is missing its request deadline")
    deadline.check()


class ContentPolicy(StrEnum):
    NONE = "NONE"
    JSON = "JSON"
    MULTIPART = "MULTIPART"


@dataclass(frozen=True)
class ResponsePolicy:
    content_type: bytes
    max_bytes: int
    streaming: bool = False

    def __post_init__(self) -> None:
        if self.content_type not in _ALLOWED_RESPONSE_TYPES:
            raise SecurityConfigError
        maximum = 250 * 1024 * 1024
        if self.content_type != b"application/octet-stream":
            maximum = 1024 * 1024
        if (
            isinstance(self.max_bytes, bool)
            or not isinstance(self.max_bytes, int)
            or not 1 <= self.max_bytes <= maximum
            or not isinstance(self.streaming, bool)
        ):
            raise SecurityConfigError


@dataclass(frozen=True)
class RouteDefinition:
    route_id: str
    method: str
    path: str
    handler: Any
    authorizer: Any
    request_model: type[BaseModel] | None
    content_policy: ContentPolicy
    resource_profile: RouteResourceProfile
    response_policy: ResponsePolicy
    artifact_validator: Any = None

    def __post_init__(self) -> None:
        _check_route_id(self.route_id)
        _check_path(self.path)
        if (
            self.method not in _SUPPORTED_METHODS
            or not callable(self.handler)
            or not callable(self.authorizer)
            or not isinstance(self.content_policy, ContentPolicy)
            or not isinstance(self.resource_profile, RouteResourceProfile)
            or not isinstance(self.response_policy, ResponsePolicy)
            or self.resource_profile.route_id != self.route_id
        ):
            raise SecurityConfigError
        if self.resource_profile.response_body_limit != self.response_policy.max_bytes:
            raise SecurityConfigError
        if self.response_policy.streaming:
            if self.resource_profile.response_stream_limit != self.response_policy.max_bytes:
                raise SecurityConfigError
        elif self.resource_profile.response_stream_limit is not None:
            raise SecurityConfigError

        safe = self.method in _SAFE_METHODS
        if safe:
            if (
                self.content_policy is not ContentPolicy.NONE
                or self.request_model is not None
                or self.artifact_validator is not None
                or self.resource_profile.stream_request
                or self.resource_profile.multipart is not None
            ):
                raise SecurityConfigError
            return
        if self.content_policy is ContentPolicy.NONE:
            raise SecurityConfigError
        if self.content_policy is ContentPolicy.JSON:
            if (
                not isinstance(self.request_model, type)
                or not issubclass(self.request_model, BaseModel)
                or self.request_model.model_config.get("extra") != "forbid"
                or self.artifact_validator is not None
                or self.resource_profile.stream_request
                or self.resource_profile.multipart is not None
                or self.resource_profile.request_body_limit > 1024 * 1024
                or self.resource_profile.request_deadline_seconds > 30
            ):
                raise SecurityConfigError
            return
        if (
            self.request_model is not None
            or not callable(self.artifact_validator)
            or not self.resource_profile.stream_request
            or self.resource_profile.multipart is None
        ):
            raise SecurityConfigError

    @property
    def multipart_request(self) -> bool:
        return self.content_policy is ContentPolicy.MULTIPART


@dataclass(frozen=True)
class WebSocketRouteDefinition:
    path: str
    grant: ReadGrant
    handler: Any

    def __post_init__(self) -> None:
        _check_path(self.path)
        if not isinstance(self.grant, ReadGrant) or not callable(self.handler):
            raise SecurityConfigError


class RouteRegistry:
    """Mutable only during trusted startup; frozen before the launcher uses it."""

    def __init__(
        self,
        definitions=(),
        *,
        websocket_definitions=(),
    ) -> None:
        self._routes: dict[tuple[str, str], RouteDefinition] = {}
        self._websocket_routes: dict[str, ReadGrant] = {}
        self._websocket_handlers: dict[str, Any] = {}
        self._frozen = False
        for definition in definitions:
            self.register(definition)
        for definition in websocket_definitions:
            self.register_websocket(definition)

    def _check_mutable(self) -> None:
        if self._frozen:
            raise SecurityConfigError

    def freeze(self) -> None:
        self._frozen = True

    def register(self, definition: RouteDefinition) -> None:
        self._check_mutable()
        if not isinstance(definition, RouteDefinition):
            raise SecurityConfigError
        key = (definition.method, definition.path)
        if key in self._routes:
            raise SecurityConfigError
        self._routes[key] = definition

    def register_websocket(self, definition: WebSocketRouteDefinition) -> None:
        self._check_mutable()
        if not isinstance(definition, WebSocketRouteDefinition):
            raise SecurityConfigError
        if definition.path in self._websocket_routes:
            raise SecurityConfigError
        self._websocket_routes[definition.path] = definition.grant
        self._websocket_handlers[definition.path] = definition.handler

    def match(self, method: str, path: str) -> RouteDefinition | None:
        return self._routes.get((method, path))

    def path_exists(self, path: str) -> bool:
        return any(route_path == path for _, route_path in self._routes)

    @property
    def websocket_routes(self) -> dict[str, ReadGrant]:
        return dict(self._websocket_routes)

    @property
    def websocket_handlers(self) -> dict[str, Any]:
        return dict(self._websocket_handlers)

    def resource_policy(self) -> RouteResourcePolicy:
        return RouteResourcePolicy(
            {key: definition.resource_profile for key, definition in self._routes.items()}
        )


class RouteBinding:
    """Bind the exact route before outer byte accounting selects its profile."""

    def __init__(self, app: ASGIApp, registry: RouteRegistry) -> None:
        registry.freeze()
        self.app = app
        self.registry = registry

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") == "http":
            definition = self.registry.match(scope["method"], scope["path"])
            if definition is not None:
                scope["collatral.route"] = definition
                scope["collatral.resource_profile"] = definition.resource_profile
        await self.app(scope, receive, send)


@dataclass(frozen=True)
class RouteRequest:
    scope: Scope
    receive: Receive
    value: Any = None

    def commit(self, effect):
        """Run one effect only after final validated input, never twice."""
        barrier = self.scope.get("collatral.precommit")
        if barrier is None:
            barrier = PreCommitBarrier(
                lambda: self.scope.get("collatral.request_complete", False),
                before_effect=lambda: _check_scope_deadline(self.scope),
            )
            self.scope["collatral.precommit"] = barrier
        try:
            return barrier.commit(effect)
        except ResourceRejection as rejection:
            raise RequestRejection(rejection.status, rejection.code) from None


class RouteDispatcher:
    """Validate, authorize, and invoke one exact registered route."""

    def __init__(
        self,
        registry: RouteRegistry,
        fallback: ASGIApp,
        job_budget: JobBudget | None = None,
    ) -> None:
        registry.freeze()
        self.registry = registry
        self.fallback = fallback
        self.job_budget = job_budget or JobBudget()

    @staticmethod
    def _status(message: Message) -> None:
        status = message.get("status")
        if (
            isinstance(status, bool)
            or not isinstance(status, int)
            or not 200 <= status < 300
            or status in {204, 304}
        ):
            raise ResponseProtocolError("Registered route returned an invalid success status")

    @staticmethod
    def _header(message: Message, name: bytes, expected: bytes) -> None:
        values = [value for key, value in message.get("headers", []) if key.lower() == name]
        if values != [expected]:
            raise ResponseProtocolError("Registered route returned an unsafe response header")

    @staticmethod
    def _stream_length(message: Message, maximum: int) -> int:
        values = [
            value for key, value in message.get("headers", []) if key.lower() == b"content-length"
        ]
        if (
            len(values) != 1
            or not values[0].isdigit()
            or len(values[0]) > 20
            or int(values[0]) > maximum
        ):
            raise ResponseProtocolError("Registered stream has an invalid byte declaration")
        return int(values[0])

    @staticmethod
    def _decode_error(rejection: JsonRejection) -> RequestRejection:
        status = 400
        if rejection.code == "REQUEST_SCHEMA_REJECTED":
            status = 422
        elif rejection.code == "JSON_LIMIT_EXCEEDED":
            status = 413
        return RequestRejection(status, rejection.code)

    async def _request_value(
        self,
        definition: RouteDefinition,
        scope: Scope,
        receive: Receive,
    ) -> Any:
        if definition.content_policy is ContentPolicy.MULTIPART:
            outcome = definition.artifact_validator(scope, receive)
            if inspect.isawaitable(outcome):
                outcome = await outcome
            self._check_request_complete(scope)
            _check_scope_deadline(scope)
            return outcome
        if definition.content_policy is not ContentPolicy.JSON:
            return None
        message = await receive()
        if message.get("type") != "http.request" or message.get("more_body", False):
            raise RequestRejection(400, "REQUEST_TRUNCATED")
        try:
            value = decode_json(message.get("body", b""), definition.request_model)
        except JsonRejection as rejection:
            raise self._decode_error(rejection) from None
        _check_scope_deadline(scope)
        return value

    async def _authorize(self, definition: RouteDefinition, scope: Scope, value: Any) -> None:
        outcome = definition.authorizer(scope, value)
        if inspect.isawaitable(outcome):
            outcome = await outcome
        _check_scope_deadline(scope)
        if outcome is not True:
            raise RequestRejection(403, "REQUEST_REJECTED")

    @staticmethod
    def _check_request_complete(scope: Scope) -> None:
        if not scope.get("collatral.request_complete", False):
            raise RequestRejection(400, "REQUEST_TRUNCATED")

    async def _finite(self, definition: RouteDefinition, request: RouteRequest, send: Send) -> None:
        start: Message | None = None
        chunks: list[bytes] = []
        complete = False

        async def capture(message: Message) -> None:
            nonlocal start, complete
            if complete:
                raise ResponseProtocolError("Registered route completed its response twice")
            if message.get("type") == "http.response.start":
                if start is not None:
                    raise ResponseProtocolError("Registered route started its response twice")
                self._status(message)
                self._header(message, b"content-type", definition.response_policy.content_type)
                start = message
                return
            if (
                message.get("type") != "http.response.body"
                or start is None
                or message.get("more_body", False)
            ):
                raise ResponseProtocolError("Registered route returned an invalid finite response")
            body = message.get("body", b"")
            if not isinstance(body, bytes):
                raise ResponseProtocolError("Registered route returned a non-byte body")
            chunks.append(body)
            complete = True

        await definition.handler(request, capture)
        self._check_request_complete(request.scope)
        if start is None or not complete:
            raise ResponseProtocolError("Registered route returned no complete response")
        body = b"".join(chunks)
        if len(body) > definition.response_policy.max_bytes:
            raise ResponseProtocolError("Registered route exceeded its response byte limit")
        await send(start)
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def _streaming(
        self,
        definition: RouteDefinition,
        request: RouteRequest,
        send: Send,
    ) -> None:
        started = False
        complete = False
        declared = 0
        observed = 0

        async def bounded(message: Message) -> None:
            nonlocal started, complete, declared, observed
            if complete:
                raise ResponseProtocolError("Registered stream completed twice")
            if message.get("type") == "http.response.start":
                if started:
                    raise ResponseProtocolError("Registered stream started twice")
                self._status(message)
                self._header(message, b"content-type", definition.response_policy.content_type)
                declared = self._stream_length(message, definition.response_policy.max_bytes)
                started = True
                await send(message)
                return
            if message.get("type") != "http.response.body" or not started:
                raise ResponseProtocolError("Registered stream used an invalid response sequence")
            body = message.get("body", b"")
            if not isinstance(body, bytes):
                raise ResponseProtocolError("Registered stream returned a non-byte body")
            observed += len(body)
            if observed > declared:
                raise ResponseProtocolError("Registered stream exceeded its declaration")
            final = not message.get("more_body", False)
            if final and observed != declared:
                raise ResponseProtocolError("Registered stream ended before its declaration")
            await send(message)
            complete = final

        await definition.handler(request, bounded)
        self._check_request_complete(request.scope)
        if not complete:
            raise ResponseProtocolError("Registered stream returned no complete response")

    async def _run_handler(
        self,
        definition: RouteDefinition,
        request: RouteRequest,
        send: Send,
    ) -> None:
        session_id = request.scope.get("collatral.session_id")
        if not isinstance(session_id, str):
            raise ResponseProtocolError("Registered route is missing its authorised session")
        _check_scope_deadline(request.scope)
        try:
            lease = self.job_budget.acquire(session_id)
        except ResourceRejection as rejection:
            raise RequestRejection(rejection.status, rejection.code) from None
        try:
            if definition.response_policy.streaming:
                await self._streaming(definition, request, send)
            else:
                await self._finite(definition, request, send)
        finally:
            lease.release()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        definition = self.registry.match(scope["method"], scope["path"])
        if definition is None:
            if self.registry.path_exists(scope["path"]):
                raise RequestRejection(405, "METHOD_NOT_ALLOWED")
            await self.fallback(scope, receive, send)
            return
        value = await self._request_value(definition, scope, receive)
        await self._authorize(definition, scope, value)
        request = RouteRequest(scope, receive, value)
        await self._run_handler(definition, request, send)


def build_registered_browser_app(
    store: SessionStore,
    registry: RouteRegistry,
    *,
    audit: Any = None,
    job_budget: JobBudget | None = None,
) -> RouteBinding:
    """Compose the one guarded browser/route boundary used by the launcher."""
    registry.freeze()
    dispatcher = RouteDispatcher(registry, create_browser_app(store), job_budget=job_budget)
    guarded = SessionGuard(dispatcher, store, audit=audit)
    return RouteBinding(guarded, registry)


class WebSocketDispatcher:
    """Dispatch only a frozen WebSocket route after the existing guard succeeds."""

    def __init__(self, registry: RouteRegistry) -> None:
        registry.freeze()
        self.registry = registry

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "websocket":
            raise WebSocketRejection(400, "REQUEST_UNSUPPORTED")
        handler = self.registry.websocket_handlers.get(scope.get("path", ""))
        if handler is None:
            raise WebSocketRejection(404, "ROUTE_NOT_FOUND")
        await handler(scope, receive, send)


def build_registered_websocket_app(registry: RouteRegistry) -> WebSocketDispatcher:
    """Return the separate WebSocket application used by the guarded protocol."""
    return WebSocketDispatcher(registry)
