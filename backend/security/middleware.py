"""ASGI request limits, deadlines, and finite safe responses."""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Callable

from pydantic import ValidationError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.security.audit import SecurityAudit
from backend.security.headers import (
    ResponseSpec,
    build_error_response,
    build_response,
    is_safe_session_cookie,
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

    def _check_declared_length(self, scope: Scope) -> None:
        values = [
            value.strip() for name, value in scope["headers"] if name.lower() == b"content-length"
        ]
        if not values:
            return
        if any(not value.isdigit() for value in values) or len(set(values)) > 1:
            raise RequestRejection(400, "REQUEST_INVALID")
        if len(values[0]) > 20:
            raise RequestRejection(413, "BODY_TOO_LARGE")
        if int(values[0]) > self.max_body_bytes:
            raise RequestRejection(413, "BODY_TOO_LARGE")

    async def _read_body(self, receive: Receive, deadline: RequestDeadline) -> bytes:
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
            if total > self.max_body_bytes:
                raise RequestRejection(413, "BODY_TOO_LARGE")
            chunks.append(body)
            if not message.get("more_body", False):
                return b"".join(chunks)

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
        deadline = scope.get("collatral.deadline")
        if deadline is None:
            deadline = RequestDeadline(
                self.deadline_seconds,
                clock=self.clock,
                deadline_at=scope.get("collatral.deadline_at"),
            )
            scope["collatral.deadline"] = deadline
        try:
            deadline.check()
            async with asyncio.timeout(deadline.remaining):
                self._check_declared_length(scope)
                body = await self._read_body(receive, deadline)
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

    def __init__(self, app: ASGIApp, *, audit: SecurityAudit | None = None) -> None:
        self.app = app
        self.audit = audit or SecurityAudit()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            raise ValueError("This transport slice accepts HTTP scopes only")
        pending_status: int | None = None
        pending_headers: list[tuple[bytes, bytes]] = []
        sent_start = False
        response_complete = False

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
            nonlocal pending_status, pending_headers, response_complete
            if response_complete:
                raise ResponseProtocolError("Response is already complete")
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
            if message.get("more_body", False):
                raise ResponseProtocolError("Streaming responses are not supported in this slice")
            body = message.get("body", b"")
            if not isinstance(body, bytes):
                raise ResponseProtocolError("Response body must be bytes")
            response = _normalise_response(
                pending_status,
                pending_headers,
                body,
                scope["method"],
            )
            await emit(response)

        try:
            result = await self.app(scope, receive, bounded_send)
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
) -> ResponseBoundary:
    shared_audit = audit or SecurityAudit()
    limited = RequestLimits(
        app,
        max_body_bytes=max_body_bytes,
        deadline_seconds=deadline_seconds,
        clock=clock,
        audit=shared_audit,
    )
    return ResponseBoundary(limited, audit=shared_audit)
