"""Read grants and bounded WebSocket connection reservations."""

from __future__ import annotations

import asyncio
import re
import threading
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

from backend.security.bounded_json import JsonRejection, decode_json
from backend.security.launch import SecurityConfigError
from backend.security.sessions import SessionGuard

if TYPE_CHECKING:
    from backend.security.sessions import SessionStore

_SAFE_CODE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_SAFE_RESOURCE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_GLOBAL_CONNECTION_LIMIT = 16
_SESSION_CONNECTION_LIMIT = 2


class ConnectionLimitError(ValueError):
    """Safe, retryable connection-capacity rejection."""

    def __init__(self) -> None:
        super().__init__("WebSocket connection capacity is exhausted")
        self.code = "CONNECTION_LIMIT_REACHED"


@dataclass(frozen=True)
class ReadGrant:
    """Immutable read authority for one route and resource generation."""

    route_id: str
    resource_id: str
    world_id: str
    run_id: str
    epoch_id: str

    def __post_init__(self) -> None:
        if _SAFE_CODE.fullmatch(self.route_id) is None:
            raise ValueError("Invalid WebSocket route id")
        if _SAFE_RESOURCE.fullmatch(self.resource_id) is None:
            raise ValueError("Invalid WebSocket resource id")
        for value in (self.world_id, self.run_id, self.epoch_id):
            parsed = uuid.UUID(value)
            if parsed.version != 4 or str(parsed) != value:
                raise ValueError("WebSocket identity must use canonical UUIDv4 values")


_REJECTION_CODES = {
    400: frozenset({"REQUEST_INVALID", "REQUEST_UNSUPPORTED", "HOST_REJECTED"}),
    401: frozenset({"SESSION_REQUIRED", "SESSION_EXPIRED"}),
    403: frozenset({"REQUEST_REJECTED", "ORIGIN_REJECTED", "FETCH_METADATA_REJECTED"}),
    404: frozenset({"ROUTE_NOT_FOUND"}),
    405: frozenset({"METHOD_NOT_ALLOWED"}),
    408: frozenset({"REQUEST_DEADLINE"}),
    409: frozenset({"REQUEST_REJECTED"}),
    413: frozenset({"BODY_TOO_LARGE", "JSON_LIMIT_EXCEEDED"}),
    415: frozenset({"BODY_TYPE_UNSUPPORTED"}),
    417: frozenset({"EXPECTATION_REJECTED"}),
    422: frozenset({"REQUEST_SCHEMA_REJECTED"}),
    429: frozenset({"CONNECTION_LIMIT_REACHED"}),
    431: frozenset({"HEADERS_TOO_LARGE"}),
    500: frozenset({"INTERNAL_ERROR"}),
}


def normalise_rejection(status: object, code: object) -> tuple[int, str]:
    """Return only a fixed public status/code pair, never application metadata."""
    if (
        isinstance(status, int)
        and isinstance(code, str)
        and code in _REJECTION_CODES.get(status, ())
    ):
        return status, code
    return 500, "INTERNAL_ERROR"


class WebSocketRejection(ValueError):
    """Fixed rejection understood by the guarded protocol boundary."""

    def __init__(self, status: int, code: str) -> None:
        self.status, self.code = normalise_rejection(status, code)
        super().__init__(self.code)


class LiveStateEvent(BaseModel):
    """Identity-bearing outbound envelope used by the transport test route."""

    model_config = ConfigDict(extra="forbid", strict=True)

    route_id: str = Field(alias="routeId")
    resource_id: str = Field(alias="resourceId")
    world_id: str = Field(alias="worldId")
    run_id: str = Field(alias="runId")
    epoch_id: str = Field(alias="epochId")
    payload: dict[str, Any]

    def grant(self) -> ReadGrant:
        return ReadGrant(
            self.route_id,
            self.resource_id,
            self.world_id,
            self.run_id,
            self.epoch_id,
        )


class WebSocketReservation:
    """One exactly-once reservation transferred from HTTP to WebSocket."""

    def __init__(self, context: WebSocketSecurityContext, identifier: uuid.UUID) -> None:
        self._context = context
        self.id = identifier
        self.session_hash: bytes | None = None
        self.grant: ReadGrant | None = None
        self._released = False
        self._revoked = False
        self._close_callback = None
        self._close_notified = False

    @property
    def active(self) -> bool:
        with self._context.registry._lock:
            return not self._released and not self._revoked

    def release(self) -> None:
        self._context.release(self)

    def set_close_callback(self, callback) -> None:
        failed = False
        with self._context.registry._lock:
            if self._released:
                return
            self._close_callback = callback
            if self._revoked and not self._close_notified:
                if self._context.schedule(callback):
                    self._close_notified = True
                else:
                    failed = True
        if failed:
            self.release()

    def _bind(self, session_hash: bytes, grant: ReadGrant) -> None:
        with self._context.registry._lock:
            if self._released or self._revoked or self.session_hash is not None:
                raise SecurityConfigError("SECURITY_CONFIG_UNSUPPORTED")
            self._context.registry._check_session_capacity(session_hash)
            self.session_hash = session_hash
            self.grant = grant

    def _is_bound_to(self, session_hash: bytes, grant: ReadGrant) -> bool:
        with self._context.registry._lock:
            return (
                not self._released
                and not self._revoked
                and self.session_hash == session_hash
                and self.grant == grant
            )

    def _revoke(self) -> None:
        failed = False
        with self._context.registry._lock:
            if self._released or self._revoked:
                return
            self._revoked = True
            if self._close_callback is not None and not self._close_notified:
                if self._context.schedule(self._close_callback):
                    self._close_notified = True
                else:
                    failed = True
        if failed:
            self.release()

    def _release(self) -> None:
        with self._context.registry._lock:
            if self._released:
                return
            self._released = True
            self._context.registry._reservations.discard(self)
            self._close_callback = None


class ConnectionRegistry:
    """Bound global and per-session handshaking/open reservations."""

    def __init__(self, context: WebSocketSecurityContext) -> None:
        self._context = context
        self._lock = threading.RLock()
        self._reservations: set[WebSocketReservation] = set()

    @property
    def total_count(self) -> int:
        with self._lock:
            return len(self._reservations)

    def reserve(self) -> WebSocketReservation:
        with self._lock:
            if len(self._reservations) >= _GLOBAL_CONNECTION_LIMIT:
                raise ConnectionLimitError
            reservation = WebSocketReservation(self._context, uuid.uuid4())
            self._reservations.add(reservation)
            return reservation

    def _check_session_capacity(self, session_hash: bytes) -> None:
        count = sum(
            reservation.session_hash == session_hash
            and not reservation._released
            and not reservation._revoked
            for reservation in self._reservations
        )
        if count >= _SESSION_CONNECTION_LIMIT:
            raise ConnectionLimitError


class WebSocketSecurityContext:
    """Explicit ownership shared by the HTTP and WebSocket protocol layers."""

    def __init__(
        self,
        store: SessionStore,
        *,
        routes: dict[str, ReadGrant] | None = None,
        audit: Any = None,
    ) -> None:
        self.store = store
        self._routes = MappingProxyType(dict(routes or {}))
        for path, grant in self._routes.items():
            if (
                not path.startswith("/")
                or "?" in path
                or "#" in path
                or not isinstance(grant, ReadGrant)
            ):
                raise SecurityConfigError("SECURITY_CONFIG_UNSUPPORTED")
        self.audit = audit
        self.registry = ConnectionRegistry(self)
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def routes(self) -> Mapping[str, ReadGrant]:
        return self._routes

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def schedule(self, callback) -> bool:
        loop = self._loop
        if loop is None:
            return False
        try:
            loop.call_soon_threadsafe(callback)
        except RuntimeError:
            return False
        return True

    def bind_session(
        self,
        reservation: WebSocketReservation,
        session_id: str,
        grant: ReadGrant,
    ) -> None:
        self.store.bind_websocket(reservation, session_id, grant)

    def is_authorised(self, reservation: WebSocketReservation) -> bool:
        return self.store.websocket_is_authorised(reservation)

    def authorise_write(self, reservation: WebSocketReservation, write) -> bool:
        return self.store.authorise_websocket_write(reservation, write)

    def release(self, reservation: WebSocketReservation) -> None:
        self.store.release_websocket(reservation)


class WebSocketGuard:
    """Authenticate exact routes and validate every outbound live-state envelope."""

    def __init__(self, app: Any, context: WebSocketSecurityContext) -> None:
        self.app = app
        self.context = context
        self.sessions = SessionGuard(app, context.store, audit=context.audit)

    def _validate_outbound(
        self,
        message: dict[str, Any],
        grant: ReadGrant,
        reservation: WebSocketReservation,
    ) -> dict[str, Any]:
        message_type = message.get("type")
        if message_type == "websocket.accept":
            if message.get("headers") or message.get("subprotocol") is not None:
                raise WebSocketRejection(500, "SECURITY_CONFIG_UNSUPPORTED")
            return {"type": "websocket.accept"}
        if message_type == "websocket.close":
            if message.get("code", 1000) not in {1000, 1001} or message.get("reason", ""):
                raise WebSocketRejection(500, "SECURITY_CONFIG_UNSUPPORTED")
            return {"type": "websocket.close", "code": message.get("code", 1000)}
        if message_type != "websocket.send":
            raise WebSocketRejection(500, "SECURITY_CONFIG_UNSUPPORTED")
        if set(message) != {"type", "text"} or not isinstance(message["text"], str):
            raise WebSocketRejection(500, "SECURITY_CONFIG_UNSUPPORTED")
        text = message["text"]
        try:
            raw = text.encode("utf-8")
        except UnicodeEncodeError:
            raise WebSocketRejection(500, "SECURITY_CONFIG_UNSUPPORTED") from None
        if len(raw) > 256 * 1024:
            raise WebSocketRejection(413, "BODY_TOO_LARGE")
        try:
            event = decode_json(raw, LiveStateEvent)
        except JsonRejection as rejection:
            status = 400
            if rejection.code == "JSON_LIMIT_EXCEEDED":
                status = 413
            elif rejection.code == "REQUEST_SCHEMA_REJECTED":
                status = 422
            raise WebSocketRejection(status, rejection.code) from None
        if not isinstance(event, LiveStateEvent) or event.grant() != grant:
            raise WebSocketRejection(403, "REQUEST_REJECTED")
        if not self.context.is_authorised(reservation):
            raise WebSocketRejection(401, "SESSION_REQUIRED")
        return {"type": "websocket.send", "text": text}

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "websocket":
            raise WebSocketRejection(400, "REQUEST_UNSUPPORTED")
        reservation = scope.get("collatral.websocket.reservation")
        if not isinstance(reservation, WebSocketReservation):
            raise WebSocketRejection(500, "SECURITY_CONFIG_UNSUPPORTED")
        session_id = await self.sessions.require_websocket(scope)
        grant = self.context.routes.get(scope.get("path", ""))
        if grant is None or scope.get("query_string", b""):
            raise WebSocketRejection(404, "ROUTE_NOT_FOUND")
        self.context.bind_session(reservation, session_id, grant)
        scope["collatral.websocket.grant"] = grant

        async def guarded_send(message: dict[str, Any]) -> None:
            await send(self._validate_outbound(message, grant, reservation))

        await self.app(scope, receive, guarded_send)
