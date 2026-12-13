"""Closed loopback-only Uvicorn configuration."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from uvicorn import Config, Server

from backend.security.audit import SecurityAudit
from backend.security.middleware import (
    RouteResourcePolicy,
    RouteResourceProfile,
    secure_application,
)

EXPECTED_UVICORN_VERSION = "0.55.0"
EXPECTED_H11_VERSION = "0.16.0"
EXPECTED_WEBSOCKETS_VERSION = "17.4"


class SecurityConfigError(ValueError):
    def __init__(self, code: str = "SECURITY_CONFIG_UNSUPPORTED") -> None:
        super().__init__(code)
        self.code = code


def verify_runtime_compatibility(
    uvicorn_version: str | None = None,
    h11_version: str | None = None,
    websockets_version: str | None = None,
) -> None:
    """Fail closed if any reviewed protocol implementation changed."""
    try:
        actual_uvicorn = version("uvicorn") if uvicorn_version is None else uvicorn_version
        actual_h11 = version("h11") if h11_version is None else h11_version
        actual_websockets = (
            version("websockets") if websockets_version is None else websockets_version
        )
    except PackageNotFoundError:
        raise SecurityConfigError from None
    if (
        actual_uvicorn != EXPECTED_UVICORN_VERSION
        or actual_h11 != EXPECTED_H11_VERSION
        or actual_websockets != EXPECTED_WEBSOCKETS_VERSION
    ):
        raise SecurityConfigError


@dataclass(frozen=True)
class LaunchPolicy:
    host: str = "127.0.0.1"
    port: int = 0
    header_bytes: int = 16_384
    header_fields: int = 100
    max_body_bytes: int = 1024 * 1024
    deadline_seconds: float = 30.0
    shutdown_grace_seconds: float = 5.0

    def __post_init__(self) -> None:
        if self.host != "127.0.0.1":
            raise SecurityConfigError("LOOPBACK_ONLY")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or self.port != 0:
            raise SecurityConfigError
        integer_limits = (
            (self.header_bytes, 16_384),
            (self.header_fields, 100),
            (self.max_body_bytes, 1024 * 1024),
        )
        for value, maximum in integer_limits:
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
                raise SecurityConfigError
        for value, maximum in ((self.deadline_seconds, 30.0), (self.shutdown_grace_seconds, 5.0)):
            if (
                isinstance(value, bool)
                or not isinstance(value, int | float)
                or not math.isfinite(value)
                or not 0 < value <= maximum
            ):
                raise SecurityConfigError


class ScopeDispatcher:
    """Keep HTTP-only wrappers away from the separate WebSocket guard."""

    def __init__(self, http_app: Any, websocket_app: Any) -> None:
        self.http_app = http_app
        self.websocket_app = websocket_app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") == "http":
            await self.http_app(scope, receive, send)
        elif scope.get("type") == "websocket":
            await self.websocket_app(scope, receive, send)
        else:
            from backend.security.middleware import RequestRejection

            raise RequestRejection(400, "REQUEST_UNSUPPORTED")


def build_uvicorn_config(
    app: Any,
    policy: LaunchPolicy | None = None,
    *,
    audit: SecurityAudit | None = None,
    websocket_context: Any = None,
    resource_profiles: RouteResourcePolicy | None = None,
    websocket_app: Any = None,
) -> Any:
    """Build the closed loopback HTTP and guarded read-only WebSocket configuration."""
    verify_runtime_compatibility()
    selected = policy or LaunchPolicy()
    shared_audit = audit or SecurityAudit()
    selected_profiles = resource_profiles
    if selected_profiles is None:
        selected_profiles = RouteResourcePolicy(
            default_profile=RouteResourceProfile(
                route_id="ORDINARY_HTTP",
                request_body_limit=selected.max_body_bytes,
                request_deadline_seconds=selected.deadline_seconds,
            )
        )
    else:
        from backend.security.registration import RouteBinding

        if isinstance(app, RouteBinding):
            selected_profiles = selected_profiles.with_default(
                RouteResourceProfile(
                    route_id="ORDINARY_HTTP",
                    request_body_limit=selected.max_body_bytes,
                    request_deadline_seconds=selected.deadline_seconds,
                )
            )
    secured_http = secure_application(
        app,
        max_body_bytes=selected.max_body_bytes,
        deadline_seconds=selected.deadline_seconds,
        audit=shared_audit,
        resource_profiles=selected_profiles,
    )
    from backend.security.protocol import GuardedH11Protocol
    from backend.security.sessions import SessionStore
    from backend.security.websocket import WebSocketGuard, WebSocketSecurityContext
    from backend.security.websocket_protocol import GuardedWebSocketsProtocol

    selected_context = websocket_context or WebSocketSecurityContext(
        SessionStore(), audit=shared_audit
    )
    selected_websocket_app = app if websocket_app is None else websocket_app
    secured_app = ScopeDispatcher(
        secured_http,
        WebSocketGuard(selected_websocket_app, selected_context),
    )

    config = Config(
        app=secured_app,
        host=selected.host,
        port=selected.port,
        uds=None,
        fd=None,
        http=GuardedH11Protocol,
        http2=False,
        ws=GuardedWebSocketsProtocol,
        ws_max_size=256 * 1024,
        ws_max_queue=32,
        ws_ping_interval=None,
        ws_ping_timeout=None,
        ws_per_message_deflate=False,
        loop="asyncio",
        interface="asgi3",
        reload=False,
        workers=1,
        proxy_headers=False,
        access_log=False,
        server_header=False,
        date_header=False,
        forwarded_allow_ips=[],
        root_path="",
        timeout_graceful_shutdown=math.ceil(selected.shutdown_grace_seconds),
        log_config=None,
        log_level="info",
        use_colors=False,
        h11_max_incomplete_event_size=selected.header_bytes,
        ssl_keyfile=None,
        ssl_certfile=None,
        ssl_keyfile_password=None,
        ssl_ca_certs=None,
    )
    config.security_policy = selected  # type: ignore[attr-defined]
    config.security_audit = shared_audit  # type: ignore[attr-defined]
    config.websocket_security = selected_context  # type: ignore[missing-attribute]
    config.resource_profiles = selected_profiles  # type: ignore[missing-attribute]
    error_logger = logging.getLogger("uvicorn.error")
    previous_level = error_logger.level
    error_logger.setLevel(logging.INFO)
    try:
        config.load()
    finally:
        error_logger.setLevel(previous_level)
    loaded_app = config.loaded_app
    while True:
        if loaded_app.__class__.__name__ == "MessageLoggerMiddleware":
            raise SecurityConfigError
        next_app = vars(loaded_app).get("app")
        if next_app is None:
            break
        loaded_app = next_app
    return config


def verified_bound_port(server: Any) -> int:
    """Return the sole actual numeric-loopback listener port or fail closed."""
    try:
        sockets = [socket for listener in server.servers for socket in listener.sockets]
    except AttributeError, TypeError:
        raise SecurityConfigError from None
    if len(sockets) != 1:
        raise SecurityConfigError
    try:
        host, port = sockets[0].getsockname()[:2]
    except OSError, TypeError, ValueError:
        raise SecurityConfigError from None
    if (
        host != "127.0.0.1"
        or isinstance(port, bool)
        or not isinstance(port, int)
        or not 1 <= port <= 65535
    ):
        raise SecurityConfigError
    return port


class LocalTransportServer:
    """Programmatic loopback server with verified startup and bounded shutdown."""

    def __init__(
        self,
        app: Any,
        policy: LaunchPolicy | None = None,
        *,
        audit: SecurityAudit | None = None,
        websocket_context: Any = None,
        resource_profiles: RouteResourcePolicy | None = None,
        websocket_app: Any = None,
    ) -> None:
        self.app = app
        self.policy = policy or LaunchPolicy()
        self.audit = audit
        self.websocket_context = websocket_context
        self.resource_profiles = resource_profiles
        self.websocket_app = websocket_app
        self.server: Any = None
        self.server_state: Any = None
        self.config: Any = None
        self.port: int | None = None
        self._serve_task: asyncio.Task[Any] | None = None

    async def start(self) -> LocalTransportServer:
        if self.server is not None:
            raise SecurityConfigError
        self.config = build_uvicorn_config(
            self.app,
            self.policy,
            audit=self.audit,
            websocket_context=self.websocket_context,
            resource_profiles=self.resource_profiles,
            websocket_app=self.websocket_app,
        )
        self.websocket_context = self.config.websocket_security
        self.websocket_context.bind_loop(asyncio.get_running_loop())
        self.server = Server(self.config)
        self.server_state = self.server.server_state
        self._serve_task = asyncio.create_task(self.server.serve())
        try:
            async with asyncio.timeout(5):
                while not self.server.started:
                    if self._serve_task.done():
                        await self._serve_task
                    await asyncio.sleep(0.01)
            self.port = verified_bound_port(self.server)
        except BaseException:
            await self.stop()
            raise
        return self

    async def stop(self) -> None:
        if self.server is None:
            return
        self.server.should_exit = True
        task = self._serve_task
        if task is not None:
            wait_seconds = math.ceil(self.policy.shutdown_grace_seconds) + 2
            await asyncio.wait({task}, timeout=wait_seconds)
            if not task.done():
                for connection in list(self.server_state.connections):
                    if connection.transport is not None:
                        connection.transport.abort()
                for active_task in list(self.server_state.tasks):
                    active_task.cancel()
                task.cancel()
                await asyncio.wait({task}, timeout=1)
            if task.done():
                with contextlib.suppress(BaseException):
                    await task
        for connection in list(self.server_state.connections):
            if connection.transport is not None:
                connection.transport.abort()
        remaining = list(self.server_state.tasks)
        for active_task in remaining:
            active_task.cancel()
        if remaining:
            await asyncio.wait(remaining, timeout=1)
        try:
            async with asyncio.timeout(1):
                while (
                    self.server_state.tasks
                    or self.server_state.connections
                    or (task is not None and not task.done())
                ):
                    await asyncio.sleep(0.01)
        except TimeoutError:
            if task is not None and not task.done():
                raise SecurityConfigError from None
            raise RuntimeError("Server shutdown did not settle all connections and tasks") from None
        finally:
            if task is None or task.done():
                self._serve_task = None

    async def __aenter__(self) -> LocalTransportServer:
        return await self.start()

    async def __aexit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        await self.stop()
