"""ASGI request limits, deadlines, and finite safe responses."""

from __future__ import annotations

import asyncio
import math
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.security.audit import SecurityAudit
from backend.security.headers import (
    ResponseSpec,
    build_error_response,
    build_response,
    is_safe_session_cookie,
)
from backend.security.multipart import (
    MultipartPolicy,
    MultipartRejection,
    MultipartStreamGuard,
    multipart_boundary,
)
from contracts.api.errors import ApiErrorResponse


class RequestRejection(ValueError):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


class ResponseProtocolError(RuntimeError):
    pass


class RequestDeadline:
    """An absolute monotonic deadline shared with cancellation-safe handlers."""

    def __init__(
        self,
        seconds: float = 30.0,
        *,
        clock: Callable[[], float] = time.monotonic,
        deadline_at: float | None = None,
    ) -> None:
        if isinstance(seconds, bool) or not math.isfinite(seconds) or seconds <= 0:
            raise ValueError("Deadline seconds must be a positive finite number")
        if deadline_at is not None and not math.isfinite(deadline_at):
            raise ValueError("Absolute deadline must be finite")
        self.clock = clock
        self.deadline_at = clock() + seconds if deadline_at is None else deadline_at

    @property
    def expired(self) -> bool:
        return self.clock() >= self.deadline_at

    @property
    def remaining(self) -> float:
        return max(0.0, self.deadline_at - self.clock())

    def check(self) -> None:
        """Raise a safe rejection when the absolute deadline has passed."""
        if self.expired:
            raise RequestRejection(408, "REQUEST_DEADLINE")


@dataclass(frozen=True)
class RouteResourceProfile:
    """Exact route limits; no production route is registered by this type."""

    route_id: str
    request_body_limit: int = 1024 * 1024
    request_deadline_seconds: float = 30.0
    stream_request: bool = False
    response_stream_limit: int | None = None
    response_body_limit: int = 1024 * 1024
    multipart: Any = None

    def __post_init__(self) -> None:
        if re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", self.route_id) is None:
            raise ValueError("Route id must be a stable uppercase code")
        for value, maximum in (
            (self.request_body_limit, 250 * 1024 * 1024),
            (self.response_stream_limit, 250 * 1024 * 1024),
            (self.response_body_limit, 250 * 1024 * 1024),
        ):
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum
            ):
                raise ValueError("Resource byte limit is outside the approved range")
        if self.response_body_limit is None:
            raise ValueError("Finite response byte limit is required")
        if (
            isinstance(self.request_deadline_seconds, bool)
            or not isinstance(self.request_deadline_seconds, int | float)
            or not math.isfinite(self.request_deadline_seconds)
            or not 0 < self.request_deadline_seconds <= 120
        ):
            raise ValueError("Resource deadline is outside the approved range")
        if not isinstance(self.stream_request, bool):
            raise ValueError("stream_request must be Boolean")
        if self.multipart is not None and not isinstance(self.multipart, MultipartPolicy):
            raise ValueError("multipart must be a MultipartPolicy")
        if self.multipart is not None and not self.stream_request:
            raise ValueError("Multipart rules require a streaming request profile")


class RouteResourcePolicy:
    """Resolve only exact method/path profiles and use an ordinary default otherwise."""

    def __init__(
        self,
        profiles: Mapping[tuple[str, str], RouteResourceProfile] | None = None,
        *,
        default_profile: RouteResourceProfile | None = None,
    ) -> None:
        self.default_profile = default_profile or RouteResourceProfile(route_id="ORDINARY_HTTP")
        self._profiles = dict(profiles or {})
        for (method, path), profile in self._profiles.items():
            if (
                re.fullmatch(r"[A-Z]+", method) is None
                or not path.startswith("/")
                or "?" in path
                or "#" in path
                or not isinstance(profile, RouteResourceProfile)
            ):
                raise ValueError("Resource profiles require exact method/path mappings")

    def with_default(self, default_profile: RouteResourceProfile) -> RouteResourcePolicy:
        """Overlay the same exact profiles on a different built-in default."""
        return RouteResourcePolicy(self._profiles, default_profile=default_profile)

    def profile_for(self, scope: Scope) -> RouteResourceProfile:
        bound = scope.get("collatral.resource_profile")
        if bound is not None:
            if not isinstance(bound, RouteResourceProfile):
                raise ValueError("Bound route resource profile has an invalid type")
            return bound
        return self._profiles.get((scope["method"], scope["path"]), self.default_profile)


class BoundedByteStream:
    """Public bounded ASGI receive stream with byte and completion evidence."""

    def __init__(self, receive: Receive) -> None:
        self._receive = receive
        self.total_bytes = 0
        self.complete = False

    async def __call__(self) -> Message:
        if self.complete:
            raise ResponseProtocolError("Bounded stream is already complete")
        message = await self._receive()
        body = message.get("body", b"")
        if not isinstance(body, bytes):
            raise ResponseProtocolError("Bounded stream body must be bytes")
        self.total_bytes += len(body)
        self.complete = not message.get("more_body", False)
        return message

    async def read(self) -> bytes:
        message = await self()
        return message.get("body", b"")

    async def __aiter__(self):
        while not self.complete:
            yield await self.read()


class RequestLimits:
    """Bound and pre-consume small request bodies before application dispatch."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_body_bytes: int = 1024 * 1024,
        deadline_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        audit: SecurityAudit | None = None,
        resource_profiles: RouteResourcePolicy | None = None,
    ) -> None:
        if (
            isinstance(max_body_bytes, bool)
            or not isinstance(max_body_bytes, int)
            or max_body_bytes < 1
        ):
            raise ValueError("Body limit must be a positive integer")
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.deadline_seconds = deadline_seconds
        self.clock = clock
        self.audit = audit or SecurityAudit()
        self.resource_profiles = resource_profiles or RouteResourcePolicy(
            default_profile=RouteResourceProfile(
                route_id="ORDINARY_HTTP",
                request_body_limit=max_body_bytes,
                request_deadline_seconds=deadline_seconds,
            )
        )

    def _check_declared_length(self, scope: Scope, limit: int) -> None:
        values = [
            value.strip() for name, value in scope["headers"] if name.lower() == b"content-length"
        ]
        if not values:
            return
        if any(not value.isdigit() for value in values) or len(set(values)) > 1:
            raise RequestRejection(400, "REQUEST_INVALID")
        if len(values[0]) > 20:
            raise RequestRejection(413, "BODY_TOO_LARGE")
        if int(values[0]) > limit:
            raise RequestRejection(413, "BODY_TOO_LARGE")

    async def _read_body(
        self,
        receive: Receive,
        deadline: RequestDeadline,
        limit: int,
    ) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            deadline.check()
            message = await receive()
            deadline.check()
            if message["type"] == "http.disconnect":
                raise RequestRejection(400, "REQUEST_TRUNCATED")
            if message["type"] != "http.request":
                raise ResponseProtocolError("Unexpected ASGI request message")
            body = message.get("body", b"")
            if not isinstance(body, bytes):
                raise ResponseProtocolError("ASGI request body must be bytes")
            total += len(body)
            if total > limit:
                raise RequestRejection(413, "BODY_TOO_LARGE")
            chunks.append(body)
            if not message.get("more_body", False):
                return b"".join(chunks)

    def stream(
        self,
        receive: Receive,
        deadline: RequestDeadline,
        profile: RouteResourceProfile,
        scope: Scope,
    ) -> BoundedByteStream:
        total = 0
        guard = None
        if profile.multipart is not None:
            definition = scope.get("collatral.route")
            if definition is not None and getattr(definition, "multipart_request", False):
                values = [
                    value for name, value in scope["headers"] if name.lower() == b"content-type"
                ]
                if len(values) != 1 or values[0].split(b";", 1)[0].strip().lower() != (
                    b"multipart/form-data"
                ):
                    raise RequestRejection(415, "CONTENT_TYPE_REJECTED")
            try:
                guard = MultipartStreamGuard(
                    profile.multipart,
                    multipart_boundary(scope["headers"]),
                )
            except MultipartRejection as rejection:
                raise RequestRejection(rejection.status, rejection.code) from None

        async def bounded() -> Message:
            nonlocal total
            deadline.check()
            message = await receive()
            deadline.check()
            if message["type"] == "http.disconnect":
                raise RequestRejection(400, "REQUEST_TRUNCATED")
            if message["type"] != "http.request":
                raise ResponseProtocolError("Unexpected ASGI request message")
            body = message.get("body", b"")
            if not isinstance(body, bytes):
                raise ResponseProtocolError("ASGI request body must be bytes")
            total += len(body)
            if total > profile.request_body_limit:
                raise RequestRejection(413, "BODY_TOO_LARGE")
            if guard is not None:
                try:
                    guard.feed(body, final=not message.get("more_body", False))
                except MultipartRejection as rejection:
                    raise RequestRejection(rejection.status, rejection.code) from None
            if not message.get("more_body", False):
                scope["collatral.request_complete"] = True
            return message

        return BoundedByteStream(bounded)

    async def _send_rejection(self, send: Send, rejection: RequestRejection, _method: str) -> None:
        self.audit.record(
            "REQUEST_REJECTED",
            code=rejection.code,
            status=rejection.status,
        )
        # Keep the internal body so the outer boundary can preserve its code;
        # only that outer boundary removes response bodies for HEAD requests.
        response = build_error_response(rejection.status, rejection.code, method="GET")
        await send(
            {
                "type": "http.response.start",
                "status": response.status,
                "headers": response.headers,
            }
        )
        await send({"type": "http.response.body", "body": response.body, "more_body": False})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            raise ValueError("This transport slice accepts HTTP scopes only")
        profile = self.resource_profiles.profile_for(scope)
        scope["collatral.resource_profile"] = profile
        scope["collatral.request_complete"] = False
        deadline = scope.get("collatral.deadline")
        if deadline is None:
            deadline = RequestDeadline(
                profile.request_deadline_seconds,
                clock=self.clock,
                deadline_at=scope.get("collatral.deadline_at"),
            )
            scope["collatral.deadline"] = deadline
        try:
            deadline.check()
            async with asyncio.timeout(deadline.remaining):
                self._check_declared_length(scope, profile.request_body_limit)
                if profile.stream_request:
                    result = await self.app(
                        scope,
                        self.stream(receive, deadline, profile, scope),
                        send,
                    )
                else:
                    body = await self._read_body(
                        receive,
                        deadline,
                        profile.request_body_limit,
                    )
                    scope["collatral.request_complete"] = True
                    deadline.check()
                    replayed = False

                    async def replay() -> Message:
                        nonlocal replayed
                        if not replayed:
                            replayed = True
                            return {"type": "http.request", "body": body, "more_body": False}
                        return await receive()

                    result = await self.app(scope, replay, send)
                deadline.check()
                if result is not None:
                    raise ResponseProtocolError("ASGI applications must return None")
        except TimeoutError:
            await self._send_rejection(
                send, RequestRejection(408, "REQUEST_DEADLINE"), scope["method"]
            )
        except RequestRejection as rejection:
            await self._send_rejection(send, rejection, scope["method"])


_ERROR_CODES = {
    400: "REQUEST_INVALID",
    401: "SESSION_REQUIRED",
    403: "REQUEST_REJECTED",
    404: "ROUTE_NOT_FOUND",
    405: "METHOD_REJECTED",
    408: "REQUEST_DEADLINE",
    409: "REQUEST_REJECTED",
    413: "BODY_TOO_LARGE",
    415: "CONTENT_TYPE_REJECTED",
    416: "REQUEST_REJECTED",
    417: "EXPECTATION_REJECTED",
    422: "REQUEST_SCHEMA_REJECTED",
    431: "HEADERS_TOO_LARGE",
    500: "INTERNAL_ERROR",
}


def _content_type(headers: list[tuple[bytes, bytes]]) -> bytes:
    values = [value for name, value in headers if name.lower() == b"content-type"]
    if not values:
        return b"application/octet-stream"
    if len(set(values)) != 1:
        raise ResponseProtocolError("Conflicting response content types")
    return values[0]


def _normalise_response(
    status: int,
    headers: list[tuple[bytes, bytes]],
    body: bytes,
    method: str,
) -> ResponseSpec:
    cookies = [value for name, value in headers if name.lower() == b"set-cookie"]
    if len(cookies) > 1 or (cookies and not is_safe_session_cookie(cookies[0])):
        raise ResponseProtocolError("Response supplied an unsafe cookie")
    if status >= 400:
        if cookies:
            raise ResponseProtocolError("Error responses cannot set cookies")
        try:
            payload = ApiErrorResponse.model_validate_json(body)
            if payload.error.details:
                raise ValueError("Unsafe error details")
            code = payload.error.code
        except ValidationError, ValueError, TypeError:
            code = _ERROR_CODES.get(status, "REQUEST_REJECTED")
        return build_error_response(status, code, method=method)
    return build_response(
        status,
        body,
        content_type=_content_type(headers),
        method=method,
        set_cookie=cookies[0] if cookies else None,
    )


class ResponseBoundary:
    """Replace unsafe responses and emit only finite, fully framed responses."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        audit: SecurityAudit | None = None,
        resource_profiles: RouteResourcePolicy,
    ) -> None:
        self.app = app
        self.audit = audit or SecurityAudit()
        self.resource_profiles = resource_profiles

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            raise ValueError("This transport slice accepts HTTP scopes only")
        pending_status: int | None = None
        pending_headers: list[tuple[bytes, bytes]] = []
        sent_start = False
        response_complete = False
        profile = self.resource_profiles.profile_for(scope)
        stream_limit = profile.response_stream_limit if profile is not None else None
        streaming = False
        declared_length = 0
        response_bytes = 0

        async def emit_stream_start(status: int, headers: list[tuple[bytes, bytes]]) -> None:
            nonlocal streaming, declared_length, sent_start
            if status != 200 or stream_limit is None:
                raise ResponseProtocolError("Streaming requires a successful profiled response")
            values = [value.strip() for name, value in headers if name.lower() == b"content-length"]
            if len(values) != 1 or not values[0].isdigit() or len(values[0]) > 20:
                raise ResponseProtocolError("Streaming requires one exact Content-Length")
            declared_length = int(values[0])
            if declared_length > stream_limit:
                raise ResponseProtocolError("Streaming response exceeds its byte limit")
            response = _normalise_response(status, headers, b"", scope["method"])
            response_headers = [
                (name, str(declared_length).encode("ascii") if name == b"content-length" else value)
                for name, value in response.headers
            ]
            await send(
                {
                    "type": "http.response.start",
                    "status": response.status,
                    "headers": response_headers,
                }
            )
            sent_start = True
            streaming = True

        async def emit(response: ResponseSpec) -> None:
            nonlocal sent_start, response_complete
            sent_start = True
            await send(
                {
                    "type": "http.response.start",
                    "status": response.status,
                    "headers": response.headers,
                }
            )
            await send({"type": "http.response.body", "body": response.body, "more_body": False})
            response_complete = True

        async def bounded_send(message: Message) -> None:
            nonlocal pending_status, pending_headers, response_complete, response_bytes
            if response_complete:
                raise ResponseProtocolError("Response is already complete")
            deadline = scope.get("collatral.deadline")
            if deadline is not None:
                deadline.check()
            if message["type"] == "http.response.start":
                if pending_status is not None:
                    raise ResponseProtocolError("Response started twice")
                status = message["status"]
                if (
                    isinstance(status, bool)
                    or not isinstance(status, int)
                    or not 200 <= status <= 599
                    or status in {204, 304}
                ):
                    raise ResponseProtocolError("Unsupported response status")
                pending_status = status
                pending_headers = list(message.get("headers", []))
                return
            if message["type"] != "http.response.body" or pending_status is None:
                raise ResponseProtocolError("Invalid ASGI response sequence")
            body = message.get("body", b"")
            if not isinstance(body, bytes):
                raise ResponseProtocolError("Response body must be bytes")
            if stream_limit is not None and pending_status == 200:
                if not streaming:
                    await emit_stream_start(pending_status, pending_headers)
                response_bytes += len(body)
                if response_bytes > declared_length or response_bytes > stream_limit:
                    raise ResponseProtocolError("Streaming response exceeds its byte limit")
                final = not message.get("more_body", False)
                if final and response_bytes != declared_length:
                    raise ResponseProtocolError(
                        "Streaming response length does not match declaration"
                    )
                await send(
                    {
                        "type": "http.response.body",
                        "body": b"" if scope["method"] == "HEAD" else body,
                        "more_body": not final,
                    }
                )
                if final:
                    response_complete = True
                return
            if message.get("more_body", False):
                raise ResponseProtocolError("Streaming responses are not supported in this slice")
            if len(body) > profile.response_body_limit:
                raise ResponseProtocolError("Finite response exceeds its byte limit")
            response = _normalise_response(
                pending_status,
                pending_headers,
                body,
                scope["method"],
            )
            await emit(response)

        try:
            result = await self.app(scope, receive, bounded_send)
            deadline = scope.get("collatral.deadline")
            if deadline is not None:
                deadline.check()
            if result is not None:
                raise ResponseProtocolError("ASGI applications must return None")
            if not response_complete:
                raise ResponseProtocolError("ASGI application returned without a complete response")
        except asyncio.CancelledError:
            if response_complete:
                return
            raise
        except RequestRejection as rejection:
            if response_complete:
                return
            if sent_start:
                raise ResponseProtocolError(
                    "Cannot replace a response after its first write"
                ) from None
            await emit(
                build_error_response(rejection.status, rejection.code, method=scope["method"])
            )
        except Exception:
            self.audit.record("RESPONSE_REJECTED", code="INTERNAL_ERROR", status=500)
            if response_complete:
                return
            if sent_start:
                raise ResponseProtocolError(
                    "Cannot replace a response after its first write"
                ) from None
            pending_status = None
            pending_headers = []
            await emit(build_error_response(500, "INTERNAL_ERROR", method=scope["method"]))


def secure_application(
    app: ASGIApp,
    *,
    max_body_bytes: int = 1024 * 1024,
    deadline_seconds: float = 30.0,
    clock: Callable[[], float] = time.monotonic,
    audit: SecurityAudit | None = None,
    resource_profiles: RouteResourcePolicy | None = None,
) -> ASGIApp:
    shared_audit = audit or SecurityAudit()
    selected_profiles = resource_profiles or RouteResourcePolicy(
        default_profile=RouteResourceProfile(
            route_id="ORDINARY_HTTP",
            request_body_limit=max_body_bytes,
            request_deadline_seconds=deadline_seconds,
        )
    )
    from backend.security.registration import RouteBinding

    binding = app if isinstance(app, RouteBinding) else None
    inner_app = binding.app if binding is not None else app
    limited = RequestLimits(
        inner_app,
        max_body_bytes=max_body_bytes,
        deadline_seconds=deadline_seconds,
        clock=clock,
        audit=shared_audit,
        resource_profiles=selected_profiles,
    )
    bounded = ResponseBoundary(
        limited,
        audit=shared_audit,
        resource_profiles=selected_profiles,
    )
    if binding is not None:
        return RouteBinding(bounded, binding.registry)
    return bounded
