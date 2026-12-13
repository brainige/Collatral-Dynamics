"""Read-only WebSocket transport with explicit authority and memory bounds."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any
from urllib.parse import unquote

from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol
from websockets.frames import CTRL_OPCODES, DATA_OPCODES, CloseCode, Frame, Opcode, ProtocolError
from websockets.http11 import Request
from websockets.protocol import CLOSED
from websockets.server import ServerProtocol
from websockets.streams import StreamReader

from backend.security.headers import build_error_response, encode_http_response, security_headers
from backend.security.middleware import RequestRejection
from backend.security.websocket import (
    ConnectionLimitError,
    WebSocketRejection,
    WebSocketSecurityContext,
    normalise_rejection,
)

_MAX_MESSAGE_BYTES = 256 * 1024
_MAX_QUEUED_OUTPUTS = 32
_MAX_CONTROL_EVENTS = 32


def _null_logger() -> logging.Logger:
    logger = logging.Logger("collatral.websocket.null")
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    logger.setLevel(logging.CRITICAL + 1)
    return logger


class _AuthorityLost(Exception):
    pass


class GuardedStreamReader(StreamReader):
    """Reject data frames at their header before any payload allocation."""

    def __init__(self, authority) -> None:
        super().__init__()
        self.frame_mode = False
        self.rejection_code: CloseCode | None = None
        self._authority = authority
        self._stage = "header"
        self._payload_length = 0

    def _check_authority(self) -> None:
        if self.frame_mode and not self._authority():
            raise _AuthorityLost

    def _read_header(self, data: bytes | bytearray) -> None:
        first, second = data
        opcode = first & 0x0F
        if first & 0x70 or second & 0x80 != 0x80:
            self.rejection_code = CloseCode.PROTOCOL_ERROR
            raise ProtocolError("invalid frame header")
        if opcode in DATA_OPCODES:
            self.rejection_code = CloseCode.UNSUPPORTED_DATA
            raise ProtocolError("inbound application data rejected")
        if opcode not in CTRL_OPCODES:
            self.rejection_code = CloseCode.PROTOCOL_ERROR
            raise ProtocolError("invalid frame opcode")
        length = second & 0x7F
        if length > 125 or first & 0x80 == 0:
            self.rejection_code = CloseCode.PROTOCOL_ERROR
            raise ProtocolError("invalid control frame")
        self._payload_length = length
        self._stage = "mask"

    def read_exact(self, count: int):
        self._check_authority()
        if not self.frame_mode:
            data = yield from super().read_exact(count)
            return data
        data = yield from super().read_exact(count)
        self._check_authority()
        if self._stage == "header":
            if count != 2:
                raise ProtocolError("unexpected frame header read")
            self._read_header(data)
        elif self._stage == "mask":
            if count != 4:
                raise ProtocolError("unexpected frame mask read")
            self._stage = "payload"
        elif self._stage == "payload":
            if count != self._payload_length:
                raise ProtocolError("unexpected frame payload read")
            self._stage = "header"
        else:
            raise ProtocolError("invalid reader state")
        return data


class GuardedServerProtocol(ServerProtocol):
    """Gate every parser side effect and suppress unsafe parser output."""

    def __init__(self, *, authority, **kwargs) -> None:
        super().__init__(**kwargs)
        self.output_blocked = False
        self._authority = authority
        reader = self.reader
        reader.__class__ = GuardedStreamReader
        reader.frame_mode = False
        reader.rejection_code = None
        reader._authority = authority
        reader._stage = "header"
        reader._payload_length = 0

    def _clear_output(self) -> None:
        self.events.clear()
        self.writes.clear()

    def receive_data(self, data: bytes | bytearray) -> None:
        if self.reader.frame_mode and not self._authority():
            self.output_blocked = True
            self._clear_output()
            return
        super().receive_data(data)
        if self.output_blocked or (self.reader.frame_mode and not self._authority()):
            self._clear_output()

    def receive_eof(self) -> None:
        if self.reader.frame_mode and not self._authority():
            self.output_blocked = True
            self._clear_output()
            return
        super().receive_eof()
        if self.output_blocked or (self.reader.frame_mode and not self._authority()):
            self._clear_output()

    def recv_frame(self, frame: Frame) -> None:
        if (
            not self._authority()
            or self.output_blocked
            or len(self.events) >= _MAX_CONTROL_EVENTS
            or len(self.writes) >= _MAX_CONTROL_EVENTS
        ):
            self.output_blocked = True
            self._clear_output()
            return
        super().recv_frame(frame)

    def fail(self, code: CloseCode | int, reason: str = "") -> None:
        _ = reason
        if not self._authority():
            self.output_blocked = True
            self._clear_output()
            self.state = CLOSED
            return
        selected = self.reader.rejection_code or code
        super().fail(selected, "")

    def data_to_send(self) -> list[bytes]:
        if self.reader.frame_mode and not self._authority():
            self._clear_output()
            return []
        return super().data_to_send()

    def events_received(self):
        if self.reader.frame_mode and not self._authority():
            self._clear_output()
            return []
        return super().events_received()


class GuardedWebSocketsProtocol(WebSocketsSansIOProtocol):
    """Uvicorn adapter that never delegates security decisions to stock paths."""

    def __init__(
        self,
        config,
        server_state,
        app_state,
        *,
        reservation=None,
        upgrade_tail: bytes = b"",
        handshake_deadline: float | None = None,
        **_kwargs,
    ) -> None:
        self.context: WebSocketSecurityContext = config.websocket_security
        self.reservation = reservation or self.context.registry.reserve()
        self._upgrade_tail = bytes(upgrade_tail)
        self._held = bytearray()
        self._terminal = False
        self._settled = False
        self._disconnect_notified = False
        self._acceptance_started = False
        self.frames_enabled = False
        self._send_lock = asyncio.Lock()
        self._outbound_pending = 0
        self._asgi_rejection_status: int | None = None
        self._accept_response = None
        self._deadline_handle: asyncio.TimerHandle | None = None
        self._expiry_task: asyncio.Task[Any] | None = None
        try:
            super().__init__(config, server_state, app_state)
        except BaseException:
            self.reservation.release()
            raise
        self.logger = _null_logger()
        self.conn = GuardedServerProtocol(
            authority=self._frame_authorised,
            max_size=_MAX_MESSAGE_BYTES,
            logger=_null_logger(),
            extensions=[],
            subprotocols=[],
        )
        policy = config.security_policy
        self._handshake_deadline = handshake_deadline or self.loop.time() + policy.deadline_seconds
        self.reservation.set_close_callback(self.revoke)

    def _audit(self, code: str, status: int) -> None:
        if self.context.audit is not None:
            self.context.audit.record(
                "WEBSOCKET_REJECTED",
                code=code,
                method="GET",
                route_id="WEBSOCKET_ROUTE",
                status=status,
            )

    def _task_done(self, task: asyncio.Task[Any]) -> None:
        self.tasks.discard(task)
        if task.cancelled():
            return
        try:
            failure = task.exception()
        except asyncio.CancelledError:
            return
        if failure is not None:
            self._audit("INTERNAL_ERROR", 500)

    def _notify_asgi_terminal(self) -> None:
        if self._disconnect_notified:
            return
        self._disconnect_notified = True
        self.writable.set()
        self.queue.put_nowait({"type": "websocket.disconnect"})
        task = getattr(self, "asgi_task", None)
        if task is not None and not task.done() and task is not asyncio.current_task():
            self.loop.call_soon(task.cancel)

    def _frame_authorised(self) -> bool:
        return (
            self.frames_enabled
            and not self._terminal
            and self.context.is_authorised(self.reservation)
        )

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        remaining = max(0.0, self._handshake_deadline - self.loop.time())
        self._deadline_handle = self.loop.call_later(remaining, self._deadline_expired)
        if len(self._upgrade_tail) > _MAX_MESSAGE_BYTES:
            self._reject_http(413, "BODY_TOO_LARGE")

    def _deadline_expired(self) -> None:
        if not self.handshake_complete and not self._terminal:
            self._reject_http(408, "REQUEST_DEADLINE")

    def _cancel_deadline(self) -> None:
        if self._deadline_handle is not None:
            self._deadline_handle.cancel()
            self._deadline_handle = None

    def _reject_http(self, status: int, code: str) -> None:
        if self._terminal:
            return
        status, code = normalise_rejection(status, code)
        self._terminal = True
        self.frames_enabled = False
        self._held.clear()
        self._upgrade_tail = b""
        self.conn._clear_output()
        try:
            self._audit(code, status)
            if not self.handshake_complete and not self.transport.is_closing():
                response = build_error_response(status, code)
                self.transport.write(encode_http_response(response))
        except Exception:
            with contextlib.suppress(Exception):
                response = build_error_response(500, "INTERNAL_ERROR")
                if not self.handshake_complete and not self.transport.is_closing():
                    self.transport.write(encode_http_response(response))
        finally:
            self._notify_asgi_terminal()
            self.transport.close()
            self.reservation.release()

    def _write_private(self, data: bytes) -> bool:
        if self._terminal or self.transport.is_closing():
            return False
        return self.context.authorise_write(
            self.reservation,
            lambda: self.transport.write(data),
        )

    def _flush_parser_output(self) -> None:
        pending = self.conn.data_to_send()
        if pending and not self.writable.is_set():
            self.conn._clear_output()
            self.close()
            return
        for data in pending:
            if not self._write_private(data):
                self.close()
                return
        if self.conn.close_expected():
            self.close()

    def _receive_frames(self, data: bytes) -> None:
        if self._terminal:
            return
        self.conn.receive_data(data)
        if self.conn.output_blocked or not self.context.is_authorised(self.reservation):
            self.close()
            return
        self._flush_parser_output()
        for event in self.conn.events_received():
            if isinstance(event, Frame) and event.opcode is Opcode.CLOSE:
                self.close()

    def data_received(self, data: bytes) -> None:
        if self._terminal:
            return
        if self._acceptance_started and not self.frames_enabled:
            if len(self._upgrade_tail) + len(self._held) + len(data) > _MAX_MESSAGE_BYTES:
                self._reject_http(413, "BODY_TOO_LARGE")
            else:
                self._held.extend(data)
            return
        if self._acceptance_started:
            self._receive_frames(data)
            return
        try:
            self.conn.receive_data(data)
            if self.conn.handshake_exc is not None:
                self._reject_http(400, "REQUEST_INVALID")
                return
            self.handle_events()
            self._flush_parser_output()
        except Exception:
            self._audit("WEBSOCKET_PROTOCOL_ERROR", 500)
            self._reject_http(500, "INTERNAL_ERROR")

    def handle_connect(self, event: Request) -> None:
        try:
            response = self.conn.accept(event)
        except Exception:
            self._reject_http(400, "REQUEST_INVALID")
            return
        if response.status_code != 101:
            self._reject_http(400, "REQUEST_INVALID")
            return
        if self.loop.time() >= self._handshake_deadline:
            self._reject_http(408, "REQUEST_DEADLINE")
            return
        self._accept_response = response
        self._acceptance_started = True
        self.readable = False
        self.read_paused = True
        self.transport.pause_reading()
        raw_path, _, query_string = event.path.partition("?")
        path = unquote(raw_path)
        scope = {
            "type": "websocket",
            "asgi": {"version": self.config.asgi_version, "spec_version": "2.4"},
            "http_version": event.protocol.rsplit("/", 1)[1],
            "server": self.server,
            "client": self.client,
            "scheme": "ws",
            "root_path": self.root_path,
            "path": self.root_path + path,
            "raw_path": self.root_path.encode("ascii") + raw_path.encode("ascii"),
            "query_string": query_string.encode("ascii"),
            "headers": [
                (key.lower().encode("latin-1"), value.encode("latin-1"))
                for key, value in event.headers.raw_items()
            ],
            "subprotocols": [],
            "extensions": {"websocket.http.response": {}},
            "state": self.app_state.copy(),
            "collatral.websocket.reservation": self.reservation,
        }
        self.scope = scope
        self.request = event
        self.queue.put_nowait({"type": "websocket.connect"})
        self.asgi_task = self.loop.create_task(self.run_asgi(self.app))
        self.asgi_task.add_done_callback(self._task_done)
        self.tasks.add(self.asgi_task)
        self._expiry_task = self.loop.create_task(self._watch_expiry())

    async def receive(self):
        message = await self.queue.get()
        if self.read_paused and self.queue.empty():
            self.read_paused = False
            if self.frames_enabled and not self._terminal:
                self.transport.resume_reading()
        return message

    def _accept(self) -> None:
        response = self._accept_response
        if response is None:
            self._reject_http(500, "INTERNAL_ERROR")
            return
        for name, value in security_headers():
            response.headers[name.decode("ascii")] = value.decode("ascii")
        if self.loop.time() >= self._handshake_deadline:
            self._reject_http(408, "REQUEST_DEADLINE")
            return
        self.conn.send_response(response)
        payload = b"".join(self.conn.data_to_send())
        if not self._write_private(payload):
            self.close()
            return
        self._cancel_deadline()
        self.handshake_complete = True
        self.frames_enabled = True
        self.conn.reader.frame_mode = True
        self.readable = True
        pending = self._upgrade_tail + bytes(self._held)
        self._upgrade_tail = b""
        self._held.clear()
        if pending:
            self._receive_frames(pending)
        if not self._terminal:
            self.read_paused = False
            self.transport.resume_reading()

    async def _watch_expiry(self) -> None:
        try:
            while not self._terminal:
                if self.reservation.session_hash is None:
                    await asyncio.sleep(0.05)
                    continue
                if not self.context.is_authorised(self.reservation):
                    self.close()
                    return
                await asyncio.sleep(0.1)
        except asyncio.CancelledError:
            return

    async def _send_data(self, message: dict[str, Any]) -> None:
        if not self.frames_enabled or self._terminal:
            return
        if self._outbound_pending >= _MAX_QUEUED_OUTPUTS:
            self._audit("CONNECTION_LIMIT_REACHED", 429)
            self.close()
            return
        self._outbound_pending += 1
        try:
            try:
                await self._send_lock.acquire()
            except Exception:
                self._audit("WEBSOCKET_LOCK_ERROR", 500)
                raise
            try:
                await self.writable.wait()
                if self._terminal or self.disconnected:
                    return
                text = message["text"]
                try:
                    self.conn.send_text(text.encode("utf-8"))
                except Exception:
                    self._audit("WEBSOCKET_SERIALISE_ERROR", 500)
                    raise
                try:
                    pending_writes = self.conn.data_to_send()
                except Exception:
                    self._audit("WEBSOCKET_OUTPUT_ERROR", 500)
                    raise
                for data in pending_writes:
                    if not self._write_private(data):
                        self.close()
                        return
            finally:
                self._send_lock.release()
        finally:
            self._outbound_pending -= 1

    async def send(self, message: dict[str, Any]) -> None:
        message_type = message["type"]
        if message_type == "websocket.accept":
            if self.handshake_complete or self._terminal:
                raise RuntimeError("Unexpected duplicate WebSocket acceptance")
            self._accept()
        elif message_type == "websocket.send":
            try:
                await self._send_data(message)
            except Exception:
                self._audit("WEBSOCKET_SEND_ERROR", 500)
                raise
        elif message_type == "websocket.close":
            if not self.handshake_complete:
                self._reject_http(403, "REQUEST_REJECTED")
                return
            self.conn.send_close(message.get("code", 1000))
            for data in self.conn.data_to_send():
                if not self._write_private(data):
                    break
            self.close()
        elif message_type == "websocket.http.response.start":
            if message.get("headers"):
                self._reject_http(500, "INTERNAL_ERROR")
                return
            self._asgi_rejection_status = message["status"]
        elif message_type == "websocket.http.response.body":
            if message.get("more_body"):
                self._reject_http(500, "INTERNAL_ERROR")
                return
            status = self._asgi_rejection_status or 500
            code = "REQUEST_REJECTED" if status < 500 else "INTERNAL_ERROR"
            self._reject_http(status, code)
        else:
            self._reject_http(500, "INTERNAL_ERROR")

    async def run_asgi(self, app) -> None:
        try:
            result = await app(self.scope, self.receive, self.send)
            if result is not None:
                self._audit("ASGI_RESULT_REJECTED", 500)
                self._reject_http(500, "INTERNAL_ERROR")
            elif not self._terminal and not self.handshake_complete:
                self._reject_http(500, "INTERNAL_ERROR")
            elif not self._terminal:
                self.close()
        except WebSocketRejection as rejection:
            self._reject_http(rejection.status, rejection.code)
        except RequestRejection as rejection:
            self._reject_http(rejection.status, rejection.code)
        except ConnectionLimitError:
            self._reject_http(429, "CONNECTION_LIMIT_REACHED")
        except asyncio.CancelledError:
            self.close()
            raise
        except Exception:
            self._audit("WEBSOCKET_ASGI_ERROR", 500)
            self._reject_http(500, "INTERNAL_ERROR")
        finally:
            self.close()

    def revoke(self) -> None:
        if self._settled:
            self._notify_asgi_terminal()
            self.reservation.release()
            return
        self._settled = True
        self._terminal = True
        self.frames_enabled = False
        self._held.clear()
        self._upgrade_tail = b""
        self.conn._clear_output()
        self._cancel_deadline()
        if self._expiry_task is not None:
            self._expiry_task.cancel()
        self._notify_asgi_terminal()
        self.transport.abort()
        self.reservation.release()

    def close(self) -> None:
        if self._settled:
            self._notify_asgi_terminal()
            self.reservation.release()
            return
        self._settled = True
        self._terminal = True
        self._cancel_deadline()
        if self._expiry_task is not None:
            self._expiry_task.cancel()
        self._notify_asgi_terminal()
        self.transport.close()
        self.reservation.release()

    def connection_lost(self, exc) -> None:
        self.connections.discard(self)
        self.disconnected = True
        self._cancel_deadline()
        if self._expiry_task is not None:
            self._expiry_task.cancel()
        self._notify_asgi_terminal()
        self.reservation.release()
        if exc is None:
            self.transport.close()

    def shutdown(self) -> None:
        self.close()
