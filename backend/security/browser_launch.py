"""Local browser launcher with recoverable fragment bootstrap links."""

from __future__ import annotations

import contextlib
import os
import threading
import time
from collections.abc import Callable

from backend.security.audit import SecurityAudit
from backend.security.launch import (
    LaunchPolicy,
    LocalTransportServer,
    SecurityConfigError,
)
from backend.security.registration import (
    RouteRegistry,
    build_registered_browser_app,
    build_registered_websocket_app,
)
from backend.security.sessions import SessionPolicy, SessionStore
from backend.security.websocket import WebSocketSecurityContext


def _open_windows_link(url: str) -> None:
    if os.name != "nt":
        raise SecurityConfigError("LAUNCH_UNSUPPORTED")
    os.startfile(url)  # noqa: S606 - ShellExecute receives a URL, not a command string.


class LocalBrowserLauncher:
    """Own the local server, session store, and current fragment link."""

    def __init__(
        self,
        *,
        policy: LaunchPolicy | None = None,
        session_policy: SessionPolicy | None = None,
        clock: Callable[[], float] = time.monotonic,
        opener: Callable[[str], None] | None = None,
        audit: SecurityAudit | None = None,
        registry: RouteRegistry | None = None,
    ) -> None:
        self.store = SessionStore(session_policy, clock=clock)
        self.audit = audit or SecurityAudit()
        self.registry = registry or RouteRegistry()
        self._opener = opener or _open_windows_link
        guarded = build_registered_browser_app(self.store, self.registry, audit=self.audit)
        self.websocket_context = WebSocketSecurityContext(
            self.store,
            routes=self.registry.websocket_routes,
            audit=self.audit,
        )
        self._server = LocalTransportServer(
            guarded,
            policy,
            audit=self.audit,
            websocket_context=self.websocket_context,
            resource_profiles=self.registry.resource_policy(),
            websocket_app=build_registered_websocket_app(self.registry),
        )
        self._launch_lock = threading.Lock()
        self._running = False
        self._launch_url = ""

    def __repr__(self) -> str:
        return f"LocalBrowserLauncher(running={self._running})"

    @property
    def port(self) -> int:
        port = self._server.port
        if not self._running or port is None:
            raise SecurityConfigError("LAUNCH_NOT_READY")
        return port

    @property
    def launch_url(self) -> str:
        with self._launch_lock:
            if not self._running or not self._launch_url:
                raise SecurityConfigError("LAUNCH_NOT_READY")
            return self._launch_url

    def _new_link(self) -> str:
        token = self.store.issue_bootstrap()
        url = f"http://127.0.0.1:{self.port}/#{token}"
        self._launch_url = url
        return url

    async def start(self, *, open_browser: bool = True) -> None:
        if self._running:
            raise SecurityConfigError("LAUNCH_ALREADY_RUNNING")
        try:
            await self._server.start()
            with self._launch_lock:
                self._running = True
                url = self._new_link()
                if open_browser:
                    self._opener(url)
        except BaseException:
            with self._launch_lock:
                self._launch_url = ""
                self._running = False
            with contextlib.suppress(BaseException):
                self.store.close()
            with contextlib.suppress(BaseException):
                await self._server.stop()
            raise

    def open_new_session(self) -> None:
        with self._launch_lock:
            if not self._running:
                raise SecurityConfigError("LAUNCH_NOT_READY")
            url = self._new_link()
            self._opener(url)

    async def stop(self) -> None:
        with self._launch_lock:
            self._launch_url = ""
            self._running = False
        try:
            self.store.close()
        finally:
            await self._server.stop()
