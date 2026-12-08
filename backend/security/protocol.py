"""Pinned HTTP protocol and raw request-byte accounting."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
from typing import Any
from urllib.parse import unquote

import h11
from uvicorn.protocols.http.flow_control import HIGH_WATER_LIMIT
from uvicorn.protocols.http.h11_impl import (
    H11Protocol,
    RequestResponseCycle,
)

from backend.security.audit import SecurityAudit
from backend.security.headers import build_error_response, encode_http_response

CRLF = bytes.fromhex("0d0a")
CRLFCRLF = bytes.fromhex("0d0a0d0a")


class ProtocolRejection(ValueError):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


class RawRequestAccountant:
    """Account for one raw request before h11 normalisation."""

    def __init__(
        self,
        *,
        header_limit: int = 16_384,
        field_limit: int = 100,
        body_limit: int = 1024 * 1024,
    ) -> None:
        self.header_limit = header_limit
        self.field_limit = field_limit
        self.body_limit = body_limit
        self.header_bytes = 0
        self.field_count = 0
        self.body_bytes = 0
        self.head_complete = False
        self.eom = False
        self._pending = bytearray()

    def _validate_partial_line_endings(self, data: bytes) -> None:
        for index, value in enumerate(data):
            if value == 10 and (index == 0 or data[index - 1] != 13):
                raise ProtocolRejection(400, "REQUEST_INVALID")
            if value == 13 and index + 1 < len(data) and data[index + 1] != 10:
                raise ProtocolRejection(400, "REQUEST_INVALID")

    def receive(self, data: bytes) -> None:
        """Consume raw TCP bytes and enforce exact raw limits."""
        if not isinstance(data, bytes):
            raise TypeError("Raw request data must be bytes")
        if not data:
            return
        if self.eom:
            raise ProtocolRejection(400, "PIPELINE_REJECTED")
        if self.head_complete:
            self.body_bytes += len(data)
            if self.body_bytes > self.body_limit:
                raise ProtocolRejection(413, "BODY_TOO_LARGE")
            return
        combined = bytes(self._pending) + data
        self._validate_partial_line_endings(combined)
        delimiter = combined.find(CRLFCRLF)
        if delimiter < 0:
            if len(combined) > self.header_limit:
                raise ProtocolRejection(431, "HEADERS_TOO_LARGE")
            self._pending = bytearray(combined)
            return
        head_length = delimiter + len(CRLFCRLF)
        head = combined[:head_length]
        if head_length > self.header_limit:
            raise ProtocolRejection(431, "HEADERS_TOO_LARGE")
        lines = head[: -len(CRLFCRLF)].split(CRLF)
        if not lines[0]:
            raise ProtocolRejection(400, "REQUEST_INVALID")
        fields = lines[1:]
        self.field_count = sum(not line.startswith((b" ", b"\t")) for line in fields)
        if self.field_count > self.field_limit:
            raise ProtocolRejection(431, "HEADERS_TOO_LARGE")
        self.header_bytes = head_length
        self.head_complete = True
        self.body_bytes = len(combined) - head_length
        self._pending.clear()
        if self.body_bytes > self.body_limit:
            raise ProtocolRejection(413, "BODY_TOO_LARGE")

    def mark_end_of_message(self) -> None:
        if not self.head_complete:
            raise ProtocolRejection(400, "REQUEST_INVALID")
        self.eom = True


class GuardedRequestResponseCycle(RequestResponseCycle):
    """Uvicorn cycle with safe errors and no raw exception/result logging."""

    def __init__(
        self, *args: Any, protocol: GuardedH11Protocol, audit: SecurityAudit, **kwargs: Any
    ) -> None:
        super().__init__(*args, **kwargs)
        self.protocol = protocol
        self.audit = audit
        self.keep_alive = False

    async def run_asgi(self, app: Any) -> None:
        try:
            result = await app(self.scope, self.receive, self.send)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.audit.record("RESPONSE_REJECTED", code="INTERNAL_ERROR", status=500)
            if not self.response_started and not self.disconnected:
                await self.send_500_response()
            else:
                self.transport.close()
        else:
            if result is not None:
                self.audit.record("RESPONSE_REJECTED", code="INTERNAL_ERROR", status=500)
                if not self.response_started and not self.disconnected:
                    await self.send_500_response()
                else:
                    self.transport.close()
            elif not self.response_started and not self.disconnected:
                self.audit.record("RESPONSE_REJECTED", code="INTERNAL_ERROR", status=500)
                await self.send_500_response()
            elif not self.response_complete and not self.disconnected:
                self.audit.record("RESPONSE_REJECTED", code="INTERNAL_ERROR", status=500)
                self.transport.close()
        finally:
            self.on_response = lambda: None

    async def send_500_response(self) -> None:
        response = build_error_response(500, "INTERNAL_ERROR", method=self.scope["method"])
        await self.send(
            {
                "type": "http.response.start",
                "status": response.status,
                "headers": list(response.headers),
            }
        )
        await self.send({"type": "http.response.body", "body": response.body, "more_body": False})

    async def receive(self) -> Any:
        if self.waiting_for_100_continue:
            self.waiting_for_100_continue = False
            raise ProtocolRejection(417, "EXPECTATION_REJECTED")
        return await super().receive()


class GuardedH11Protocol(H11Protocol):
    """Strict one-request loopback transport for the pinned Uvicorn release."""

    def __init__(
        self, config: Any, server_state: Any, app_state: dict[str, Any], _loop: Any = None
    ) -> None:
        super().__init__(config, server_state, app_state, _loop)
        self.policy = config.security_policy
        self.audit: SecurityAudit = config.security_audit
        self.accountant = RawRequestAccountant(
            header_limit=self.policy.header_bytes,
            field_limit=self.policy.header_fields,
            body_limit=self.policy.max_body_bytes,
        )
        self._wire_pending = bytearray()
        self._head_accepted = False
        self._deadline_at: float | None = None
        self._deadline_handle: asyncio.TimerHandle | None = None
        self._terminal = False
        self._request_method = "GET"
        self._request_task: asyncio.Task[Any] | None = None
        self._terminal_task: asyncio.Task[Any] | None = None

    def _cancel_deadline(self) -> None:
        if self._deadline_handle is not None:
            self._deadline_handle.cancel()
            self._deadline_handle = None

    def connection_lost(self, exc: Exception | None) -> None:
        self._cancel_deadline()
        self._terminal = True
        super().connection_lost(exc)

    def _task_done(self, task: asyncio.Task[Any]) -> None:
        self.tasks.discard(task)
        if task.cancelled():
            return
        with contextlib.suppress(asyncio.CancelledError, Exception):
            task.exception()

    def _track_task(self, task: asyncio.Task[Any]) -> None:
        self.tasks.add(task)
        task.add_done_callback(self._task_done)

    def _start_deadline(self) -> None:
        if self._deadline_at is not None:
            return
        self._deadline_at = self.loop.time() + self.policy.deadline_seconds
        if self._deadline_at is None:
            raise RuntimeError("Request deadline was not initialised")
        self._deadline_handle = self.loop.call_at(
            self._deadline_at,
            self._on_deadline,
        )

    def _on_deadline(self) -> None:
        if self._terminal:
            self.transport.abort()
            return
        response_started = self.cycle is not None and self.cycle.response_started
        self._reject(408, "REQUEST_DEADLINE")
        if response_started:
            self.transport.abort()

    def _validate_request(self, event: h11.Request) -> None:
        if event.method == b"CONNECT":
            raise ProtocolRejection(400, "REQUEST_INVALID")
        headers = [(name.lower(), value) for name, value in event.headers]
        if any(name == b"expect" for name, _ in headers):
            raise ProtocolRejection(417, "EXPECTATION_REJECTED")
        if any(name == b"transfer-encoding" for name, _ in headers) and any(
            name == b"content-length" for name, _ in headers
        ):
            raise ProtocolRejection(400, "REQUEST_INVALID")
        connection_tokens = {
            token.strip().lower()
            for name, value in headers
            if name == b"connection"
            for token in value.split(b",")
        }
        if any(name == b"upgrade" for name, _ in headers) or b"upgrade" in connection_tokens:
            raise ProtocolRejection(400, "REQUEST_INVALID")
        hosts = [value for name, value in headers if name == b"host"]
        expected = (
            f"127.0.0.1:{self.server[1]}".encode("ascii") if self.server and self.server[1] else b""
        )
        if len(hosts) != 1 or hosts[0] != expected:
            raise ProtocolRejection(400, "HOST_REJECTED")

    def _new_scope(self, event: h11.Request) -> dict[str, Any]:
        self.headers = [(key.lower(), value) for key, value in event.headers]
        raw_path, _, query_string = event.target.partition(b"?")
        path = unquote(raw_path.decode("ascii"))
        return {
            "type": "http",
            "asgi": {"version": self.asgi_version, "spec_version": "2.3"},
            "http_version": event.http_version.decode("ascii"),
            "server": self.server,
            "client": self.client,
            "scheme": self.scheme,
            "method": event.method.decode("ascii"),
            "root_path": self.root_path,
            "path": self.root_path + path,
            "raw_path": self.root_path.encode("ascii") + raw_path,
            "query_string": query_string,
            "headers": self.headers,
            "state": self.app_state.copy(),
            "collatral.deadline_at": self._deadline_at,
        }

    def data_received(self, data: bytes) -> None:
        if self._terminal or not data:
            return
        try:
            self._start_deadline()
            if not self._head_accepted:
                self._wire_pending.extend(data)
                first_line = bytes(self._wire_pending).split(bytes.fromhex("0a"), 1)[0]
                first_line = first_line.removesuffix(bytes.fromhex("0d"))
                if first_line:
                    self._request_method = first_line.split(b" ", 1)[0].decode(
                        "ascii", errors="replace"
                    )
            self.accountant.receive(data)
            if not self._head_accepted:
                if not self.accountant.head_complete:
                    return
                self._head_accepted = True
                accepted = bytes(self._wire_pending)
                self._wire_pending.clear()
                self.conn.receive_data(accepted)
            else:
                self.conn.receive_data(data)
            self.handle_events()
        except ProtocolRejection as rejection:
            self._reject(rejection.status, rejection.code)
        except h11.RemoteProtocolError as error:
            status = error.error_status_hint
            code = "HEADERS_TOO_LARGE" if status == 431 else "REQUEST_INVALID"
            self._reject(status, code)
        except UnicodeDecodeError, UnicodeEncodeError:
            self._reject(400, "REQUEST_INVALID")

    def handle_events(self) -> None:
        while not self._terminal:
            event = self.conn.next_event()
            if event is h11.NEED_DATA:
                return
            if event is h11.PAUSED:
                trailing, _ = self.conn.trailing_data
                if trailing:
                    raise ProtocolRejection(400, "PIPELINE_REJECTED")
                self.flow.resume_reading()
                return
            if isinstance(event, h11.ConnectionClosed):
                if (
                    self.cycle is not None
                    and self.cycle.more_body
                    and not self.cycle.response_complete
                ):
                    raise ProtocolRejection(400, "REQUEST_TRUNCATED")
                return
            if isinstance(event, h11.Request):
                if self.cycle is not None:
                    raise ProtocolRejection(400, "PIPELINE_REJECTED")
                self._validate_request(event)
                scope = self._new_scope(event)
                self.cycle = GuardedRequestResponseCycle(
                    scope=scope,
                    conn=self.conn,
                    transport=self.transport,
                    flow=self.flow,
                    logger=self.logger,
                    access_logger=self.access_logger,
                    access_log=self.access_log,
                    default_headers=self.server_state.default_headers,
                    message_event=asyncio.Event(),
                    on_response=self.on_response_complete,
                    protocol=self,
                    audit=self.audit,
                )
                if self.config.reset_contextvars:
                    task = self.loop.create_task(
                        self.cycle.run_asgi(self.app), context=contextvars.Context()
                    )
                else:
                    task = self.loop.create_task(self.cycle.run_asgi(self.app))
                self._request_task = task
                self._track_task(task)
                continue
            if isinstance(event, h11.Data):
                if self.cycle is None:
                    raise ProtocolRejection(400, "REQUEST_INVALID")
                if self.conn.our_state is h11.DONE:
                    continue
                self.cycle.body += event.data
                if len(self.cycle.body) > HIGH_WATER_LIMIT:
                    self.flow.pause_reading()
                self.cycle.message_event.set()
                continue
            if isinstance(event, h11.EndOfMessage):
                self.accountant.mark_end_of_message()
                if self.conn.trailing_data[0]:
                    raise ProtocolRejection(400, "PIPELINE_REJECTED")
                if self.conn.our_state is h11.DONE:
                    self.transport.resume_reading()
                    self.conn.start_next_cycle()
                    continue
                if self.cycle is None:
                    raise ProtocolRejection(400, "REQUEST_INVALID")
                self.cycle.more_body = False
                self.cycle.message_event.set()
                if self.conn.their_state == h11.MUST_CLOSE:
                    return
                continue
            self.flow.pause_reading()
            return

    def _reject(self, status: int, code: str) -> None:
        if self._terminal:
            return
        self._terminal = True
        if self.flow is not None:
            self.flow.pause_reading()
        self.audit.record("REQUEST_REJECTED", code=code, status=status)
        if self.cycle is not None:
            self.cycle.keep_alive = False
        task = self._request_task
        if task is not None and not task.done():
            task.cancel()
        self._terminal_task = self.loop.create_task(self._settle_rejection(task, status, code))
        self._track_task(self._terminal_task)

    async def _settle_rejection(
        self, task: asyncio.Task[Any] | None, status: int, code: str
    ) -> None:
        if task is not None:
            await asyncio.wait({task}, timeout=1)
            if task.done():
                self._task_done(task)
        if self.cycle is not None:
            self.cycle.disconnected = True
        if self.cycle is not None and self.cycle.response_started:
            self.transport.abort()
            return
        if not self.transport.is_closing():
            method = self.cycle.scope["method"] if self.cycle is not None else self._request_method
            response = build_error_response(status, code, method=method)
            self.transport.write(encode_http_response(response))
            self.transport.close()
            self.loop.call_later(1, self.transport.abort)
        else:
            self.transport.abort()

    def send_400_response(self, msg: str) -> None:
        _ = msg
        self._reject(400, "REQUEST_INVALID")

    def eof_received(self) -> bool:  # type: ignore[override]
        if self._terminal:
            return False
        if self._deadline_at is None:
            self.transport.close()
            return False
        try:
            self.conn.receive_data(b"")
            self.handle_events()
            if not self.accountant.eom:
                raise ProtocolRejection(400, "REQUEST_TRUNCATED")
        except ProtocolRejection as rejection:
            self._reject(rejection.status, rejection.code)
        except h11.RemoteProtocolError:
            self._reject(400, "REQUEST_TRUNCATED")
        return True

    def on_response_complete(self) -> None:
        self.server_state.total_requests += 1
        self.transport.close()

    def timeout_keep_alive_handler(self) -> None:
        self._cancel_deadline()
        self.transport.close()
