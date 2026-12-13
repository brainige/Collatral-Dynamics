"""Browser session storage and request guards."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import math
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NoReturn

from backend.security.headers import SESSION_COOKIE_NAME
from backend.security.middleware import RequestRejection
from backend.security.multipart import MultipartRejection, multipart_boundary

if TYPE_CHECKING:
    from backend.security.websocket import ReadGrant, WebSocketReservation

_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


@dataclass(frozen=True)
class SessionPolicy:
    absolute_seconds: float = 43_200
    idle_seconds: float = 7_200
    bootstrap_seconds: float = 60
    failure_limit: int = 5
    failure_window: float = 60

    def __post_init__(self) -> None:
        limits = (
            (self.absolute_seconds, 43_200),
            (self.idle_seconds, 7_200),
            (self.bootstrap_seconds, 60),
            (self.failure_window, 60),
        )
        for value, maximum in limits:
            if (
                isinstance(value, bool)
                or not isinstance(value, int | float)
                or not math.isfinite(value)
                or not 0 < value <= maximum
            ):
                raise ValueError("Session time limits must be positive and cannot be raised")
        if (
            isinstance(self.failure_limit, bool)
            or not isinstance(self.failure_limit, int)
            or not 1 <= self.failure_limit <= 5
        ):
            raise ValueError("Bootstrap failure limit must be between one and five")


@dataclass(frozen=True)
class IssuedSession:
    session_id: str = field(repr=False)
    csrf_token: str = field(repr=False)
    cookie_max_age: int


@dataclass(frozen=True)
class AuthorizedSession:
    session_hash: bytes
    csrf_token: str = field(repr=False)


@dataclass
class _Bootstrap:
    digest: bytes
    expires_at: float
    consumed: bool = False


@dataclass
class _Session:
    csrf_token: str = field(repr=False)
    absolute_expires_at: float
    last_unsafe_at: float


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


def _valid_token(token: Any) -> bool:
    return isinstance(token, str) and _TOKEN.fullmatch(token) is not None


class SessionStore:
    """Keep only hashed session/bootstrap credentials and server-side expiry state."""

    def __init__(
        self,
        policy: SessionPolicy | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.policy = policy or SessionPolicy()
        self.clock = clock
        self._lock = threading.Lock()
        self._bootstrap: _Bootstrap | None = None
        self._sessions: dict[bytes, _Session] = {}
        self._read_grants: dict[bytes, set[ReadGrant]] = {}
        self._websocket_reservations: dict[bytes, set[WebSocketReservation]] = {}
        self._failure_count = 0
        self._failure_started = 0.0
        self._locked = False
        self._closed = False

    def __repr__(self) -> str:
        return f"SessionStore(sessions={len(self._sessions)}, closed={self._closed})"

    @property
    def session_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def _all_reservations_locked(self) -> list[WebSocketReservation]:
        return [
            reservation
            for reservations in self._websocket_reservations.values()
            for reservation in reservations
        ]

    def _revoke_session_locked(self, session_hash: bytes) -> list[WebSocketReservation]:
        self._sessions.pop(session_hash, None)
        self._read_grants.pop(session_hash, None)
        return list(self._websocket_reservations.pop(session_hash, set()))

    @staticmethod
    def _notify_revoked(reservations: list[WebSocketReservation]) -> None:
        for reservation in reservations:
            try:
                reservation._revoke()
            except Exception:
                with contextlib.suppress(Exception):
                    reservation.release()

    def _session_is_expired(self, record: _Session, now: float) -> bool:
        return (
            now >= record.absolute_expires_at
            or now - record.last_unsafe_at >= self.policy.idle_seconds
        )

    def _ensure_usable(self) -> None:
        if self._closed:
            raise RequestRejection(401, "SESSION_EXPIRED")
        if self._locked:
            raise RequestRejection(429, "BOOTSTRAP_LOCKED")

    def _failed_bootstrap(self, code: str) -> NoReturn:
        now = self.clock()
        if self._failure_count == 0 or now - self._failure_started >= self.policy.failure_window:
            self._failure_started = now
            self._failure_count = 0
        self._failure_count += 1
        if self._failure_count >= self.policy.failure_limit:
            self._locked = True
            raise RequestRejection(429, "BOOTSTRAP_LOCKED")
        raise RequestRejection(401, code)

    def issue_bootstrap(self) -> str:
        """Create a replacement link and revoke all earlier sessions atomically."""
        with self._lock:
            self._ensure_usable()
            revoked = self._all_reservations_locked()
            self._sessions.clear()
            self._read_grants.clear()
            self._websocket_reservations.clear()
            token = secrets.token_urlsafe(32)
            self._bootstrap = _Bootstrap(
                _digest(token), self.clock() + self.policy.bootstrap_seconds
            )
            self._failure_count = 0
            self._failure_started = self.clock()
        self._notify_revoked(revoked)
        return token

    async def consume_bootstrap(self, token: str) -> IssuedSession:
        with self._lock:
            self._ensure_usable()
            bootstrap = self._bootstrap
            if bootstrap is None or bootstrap.consumed or not _valid_token(token):
                self._failed_bootstrap("SESSION_REQUIRED")
            now = self.clock()
            if now >= bootstrap.expires_at:
                self._failed_bootstrap("SESSION_EXPIRED")
            if not hmac.compare_digest(bootstrap.digest, _digest(token)):
                self._failed_bootstrap("SESSION_REQUIRED")

            session_id = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(32)
            absolute_expires_at = now + self.policy.absolute_seconds
            session_hash = _digest(session_id)
            record = _Session(csrf_token, absolute_expires_at, now)
            bootstrap.consumed = True
            self._sessions[session_hash] = record
            self._failure_count = 0
            return IssuedSession(
                session_id,
                csrf_token,
                max(1, int(self.policy.absolute_seconds)),
            )

    async def authenticate(self, session_id: str, *, mutation: bool = False) -> AuthorizedSession:
        if not _valid_token(session_id):
            raise RequestRejection(401, "SESSION_REQUIRED")
        session_hash = _digest(session_id)
        revoked: list[WebSocketReservation] = []
        expired = False
        with self._lock:
            if self._closed:
                raise RequestRejection(401, "SESSION_EXPIRED")
            record = self._sessions.get(session_hash)
            if record is None:
                raise RequestRejection(401, "SESSION_REQUIRED")
            now = self.clock()
            if self._session_is_expired(record, now):
                revoked = self._revoke_session_locked(session_hash)
                expired = True
            else:
                if mutation:
                    record.last_unsafe_at = now
                authorised = AuthorizedSession(session_hash, record.csrf_token)
        self._notify_revoked(revoked)
        if expired:
            raise RequestRejection(401, "SESSION_EXPIRED")
        return authorised

    async def logout(self, session_id: str) -> None:
        if not _valid_token(session_id):
            raise RequestRejection(401, "SESSION_REQUIRED")
        with self._lock:
            session_hash = _digest(session_id)
            if session_hash not in self._sessions:
                raise RequestRejection(401, "SESSION_REQUIRED")
            revoked = self._revoke_session_locked(session_hash)
        self._notify_revoked(revoked)

    def grant_read(self, session_id: str, grant: ReadGrant) -> None:
        """Grant exact read authority while holding the session revocation lock."""
        if not _valid_token(session_id):
            raise RequestRejection(401, "SESSION_REQUIRED")
        session_hash = _digest(session_id)
        revoked: list[WebSocketReservation] = []
        expired = False
        with self._lock:
            record = self._sessions.get(session_hash)
            if record is None:
                raise RequestRejection(401, "SESSION_REQUIRED")
            if self._session_is_expired(record, self.clock()):
                revoked = self._revoke_session_locked(session_hash)
                expired = True
            else:
                self._read_grants.setdefault(session_hash, set()).add(grant)
        self._notify_revoked(revoked)
        if expired:
            raise RequestRejection(401, "SESSION_EXPIRED")

    def revoke_read(self, session_id: str, grant: ReadGrant) -> None:
        """Remove exact read authority and close every socket using that session."""
        if not _valid_token(session_id):
            raise RequestRejection(401, "SESSION_REQUIRED")
        session_hash = _digest(session_id)
        with self._lock:
            grants = self._read_grants.get(session_hash)
            if grants is not None:
                grants.discard(grant)
            revoked = list(self._websocket_reservations.get(session_hash, set()))
        self._notify_revoked(revoked)

    def bind_websocket(
        self,
        reservation: WebSocketReservation,
        session_id: str,
        grant: ReadGrant,
    ) -> None:
        """Authenticate, authorise, and bind capacity in one lock order."""
        if not _valid_token(session_id):
            raise RequestRejection(401, "SESSION_REQUIRED")
        session_hash = _digest(session_id)
        revoked: list[WebSocketReservation] = []
        rejection: RequestRejection | None = None
        with self._lock:
            record = self._sessions.get(session_hash)
            if record is None:
                rejection = RequestRejection(401, "SESSION_REQUIRED")
            elif self._session_is_expired(record, self.clock()):
                revoked = self._revoke_session_locked(session_hash)
                rejection = RequestRejection(401, "SESSION_EXPIRED")
            elif grant not in self._read_grants.get(session_hash, set()):
                rejection = RequestRejection(403, "REQUEST_REJECTED")
            else:
                reservation._bind(session_hash, grant)
                self._websocket_reservations.setdefault(session_hash, set()).add(reservation)
        self._notify_revoked(revoked)
        if rejection is not None:
            raise rejection

    def release_websocket(self, reservation: WebSocketReservation) -> None:
        """Release listener and capacity exactly once."""
        with self._lock:
            session_hash = reservation.session_hash
            if session_hash is not None:
                reservations = self._websocket_reservations.get(session_hash)
                if reservations is not None:
                    reservations.discard(reservation)
                    if not reservations:
                        self._websocket_reservations.pop(session_hash, None)
            reservation._release()

    def websocket_is_authorised(self, reservation: WebSocketReservation) -> bool:
        """Synchronously recheck session, read grant, and reservation identity."""
        session_hash = reservation.session_hash
        grant = reservation.grant
        if session_hash is None or grant is None:
            return False
        revoked: list[WebSocketReservation] = []
        authorised = False
        with self._lock:
            record = self._sessions.get(session_hash)
            if record is not None and self._session_is_expired(record, self.clock()):
                revoked = self._revoke_session_locked(session_hash)
            elif record is not None and grant in self._read_grants.get(session_hash, set()):
                authorised = reservation._is_bound_to(session_hash, grant)
        self._notify_revoked(revoked)
        return authorised

    def authorise_websocket_write(self, reservation: WebSocketReservation, write) -> bool:
        """Recheck authority and perform one synchronous write against revocation."""
        session_hash = reservation.session_hash
        grant = reservation.grant
        if session_hash is None or grant is None:
            return False
        revoked: list[WebSocketReservation] = []
        authorised = False
        with self._lock:
            record = self._sessions.get(session_hash)
            if record is not None and self._session_is_expired(record, self.clock()):
                revoked = self._revoke_session_locked(session_hash)
            elif (
                record is not None
                and grant in self._read_grants.get(session_hash, set())
                and reservation._is_bound_to(session_hash, grant)
            ):
                write()
                authorised = True
        self._notify_revoked(revoked)
        return authorised

    def close(self) -> None:
        with self._lock:
            revoked = self._all_reservations_locked()
            self._sessions.clear()
            self._read_grants.clear()
            self._websocket_reservations.clear()
            self._bootstrap = None
            self._closed = True
        self._notify_revoked(revoked)


_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_PUBLIC_PATHS = frozenset({"/", "/static/bootstrap.js", "/static/app.css"})
_BOOTSTRAP_PATH = "/api/v1/session/bootstrap"


class SessionGuard:
    """Apply browser credentials after the outer byte/deadline limits."""

    def __init__(self, app: Any, store: SessionStore, *, audit: Any = None) -> None:
        self.app = app
        self.store = store
        if audit is None:
            from backend.security.audit import SecurityAudit

            audit = SecurityAudit()
        self.audit = audit

    def _header(
        self,
        scope: Any,
        name: bytes,
        *,
        required: bool,
        status: int,
        code: str,
    ) -> bytes | None:
        values = [value for key, value in scope["headers"] if key.lower() == name]
        if len(values) > 1 or (required and not values):
            raise RequestRejection(status, code)
        return values[0] if values else None

    def _validate_host(self, scope: Any) -> None:
        server = scope.get("server")
        if (
            scope.get("scheme") not in {"http", "ws"}
            or not isinstance(server, tuple)
            or len(server) != 2
            or server[0] != "127.0.0.1"
            or isinstance(server[1], bool)
            or not isinstance(server[1], int)
            or not 1 <= server[1] <= 65_535
        ):
            raise RequestRejection(400, "HOST_REJECTED")
        expected = f"127.0.0.1:{server[1]}".encode("ascii")
        host = self._header(scope, b"host", required=True, status=400, code="HOST_REJECTED")
        if host != expected:
            raise RequestRejection(400, "HOST_REJECTED")

    def _validate_origin(self, scope: Any) -> None:
        origin = self._header(scope, b"origin", required=True, status=403, code="ORIGIN_REJECTED")
        expected = f"http://127.0.0.1:{scope['server'][1]}".encode("ascii")
        if origin != expected:
            raise RequestRejection(403, "ORIGIN_REJECTED")

    def _validate_content_type(self, scope: Any, *, multipart: bool = False) -> None:
        content_type = self._header(
            scope,
            b"content-type",
            required=True,
            status=415,
            code="CONTENT_TYPE_REJECTED",
        )
        if multipart:
            if content_type is None:
                raise RequestRejection(415, "CONTENT_TYPE_REJECTED")
            media_type = content_type.split(b";", 1)[0].strip().lower()
            if media_type != b"multipart/form-data":
                raise RequestRejection(415, "CONTENT_TYPE_REJECTED")
            try:
                multipart_boundary(scope["headers"])
            except MultipartRejection as rejection:
                raise RequestRejection(rejection.status, rejection.code) from None
            return
        if content_type != b"application/json":
            raise RequestRejection(415, "CONTENT_TYPE_REJECTED")

    def _validate_fetch(self, scope: Any, *, public_navigation: bool = False) -> None:
        site = self._header(
            scope,
            b"sec-fetch-site",
            required=False,
            status=403,
            code="FETCH_METADATA_REJECTED",
        )
        mode = self._header(
            scope,
            b"sec-fetch-mode",
            required=False,
            status=403,
            code="FETCH_METADATA_REJECTED",
        )
        destination = self._header(
            scope,
            b"sec-fetch-dest",
            required=False,
            status=403,
            code="FETCH_METADATA_REJECTED",
        )
        self._header(
            scope,
            b"sec-fetch-user",
            required=False,
            status=403,
            code="FETCH_METADATA_REJECTED",
        )
        if site is None or site == b"same-origin":
            return
        if (
            public_navigation
            and site == b"none"
            and scope["method"] in {"GET", "HEAD"}
            and mode == b"navigate"
            and destination == b"document"
        ):
            return
        raise RequestRejection(403, "FETCH_METADATA_REJECTED")

    def _session_id(self, scope: Any) -> str:
        header = self._header(scope, b"cookie", required=True, status=401, code="SESSION_REQUIRED")
        if header is None:
            raise RequestRejection(401, "SESSION_REQUIRED")
        try:
            parts = header.decode("ascii").split(";")
        except UnicodeDecodeError:
            raise RequestRejection(401, "SESSION_REQUIRED") from None
        values = []
        for part in parts:
            name, separator, value = part.strip().partition("=")
            if separator and name == SESSION_COOKIE_NAME:
                values.append(value)
        if len(values) != 1 or not _valid_token(values[0]):
            raise RequestRejection(401, "SESSION_REQUIRED")
        return values[0]

    async def require(self, scope: Any, *, mutation: bool = False) -> AuthorizedSession:
        self._validate_host(scope)
        self._validate_fetch(scope)
        if mutation:
            self._validate_origin(scope)
            definition = scope.get("collatral.route")
            self._validate_content_type(
                scope,
                multipart=getattr(definition, "multipart_request", False),
            )
        session_id = self._session_id(scope)
        authorised = await self.store.authenticate(session_id)
        if mutation:
            csrf_header = self._header(
                scope,
                b"x-collatral-csrf",
                required=True,
                status=403,
                code="CSRF_REJECTED",
            )
            if csrf_header is None:
                raise RequestRejection(403, "CSRF_REJECTED")
            try:
                csrf_token = csrf_header.decode("ascii")
            except UnicodeDecodeError:
                raise RequestRejection(403, "CSRF_REJECTED") from None
            if not _valid_token(csrf_token) or not hmac.compare_digest(
                authorised.csrf_token, csrf_token
            ):
                raise RequestRejection(403, "CSRF_REJECTED")
            authorised = await self.store.authenticate(session_id, mutation=True)
        scope["collatral.session"] = authorised
        scope["collatral.session_id"] = session_id
        return authorised

    async def require_websocket(self, scope: Any) -> str:
        """Authenticate one read-only WebSocket handshake without mutation CSRF."""
        self._validate_host(scope)
        self._validate_origin(scope)
        self._validate_fetch(scope)
        session_id = self._session_id(scope)
        authorised = await self.store.authenticate(session_id)
        scope["collatral.session"] = authorised
        scope["collatral.session_id"] = session_id
        return session_id

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            raise RequestRejection(400, "REQUEST_UNSUPPORTED")
        method = scope["method"]
        path = scope["path"]
        try:
            if method == "POST" and path == _BOOTSTRAP_PATH:
                self._validate_host(scope)
                self._validate_fetch(scope)
                self._validate_origin(scope)
                self._validate_content_type(scope)
            elif method in {"GET", "HEAD"} and path in _PUBLIC_PATHS:
                self._validate_host(scope)
                self._validate_fetch(scope, public_navigation=path == "/")
            else:
                await self.require(scope, mutation=method not in _SAFE_METHODS)
            await self.app(scope, receive, send)
        except RequestRejection as rejection:
            self.audit.record(
                "BROWSER_REQUEST_REJECTED",
                code=rejection.code,
                method=method,
                route_id="BROWSER_ROUTE",
                status=rejection.status,
            )
            raise
