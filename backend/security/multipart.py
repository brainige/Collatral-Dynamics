"""Bounded, pass-through multipart/form-data structural validation."""

from __future__ import annotations

import re
from dataclasses import dataclass

CRLF = bytes.fromhex("0d0a")
CRLFCRLF = CRLF + CRLF


class MultipartRejection(ValueError):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class MultipartPolicy:
    max_parts: int
    max_fields: int
    max_files: int
    max_field_bytes: int
    max_file_bytes: int
    max_header_bytes: int = 16_384
    max_header_fields: int = 100

    def __post_init__(self) -> None:
        for name in ("max_parts", "max_fields", "max_files"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError("Multipart counts must be non-negative integers")
        if self.max_parts < 1:
            raise ValueError("Multipart must allow at least one part")
        for name in ("max_field_bytes", "max_file_bytes"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError("Multipart payload limits must be non-negative integers")
        if (
            isinstance(self.max_header_bytes, bool)
            or not isinstance(self.max_header_bytes, int)
            or not 1 <= self.max_header_bytes <= 16_384
        ):
            raise ValueError("Multipart header-byte limit is invalid")
        if (
            isinstance(self.max_header_fields, bool)
            or not isinstance(self.max_header_fields, int)
            or not 1 <= self.max_header_fields <= 100
        ):
            raise ValueError("Multipart header-field limit is invalid")


def multipart_boundary(headers: list[tuple[bytes, bytes]]) -> bytes:
    """Return one safe boundary or reject before application dispatch."""
    values = [value.strip() for name, value in headers if name.lower() == b"content-type"]
    if len(values) != 1:
        raise MultipartRejection(400, "MULTIPART_CONTENT_TYPE_REJECTED")
    try:
        parts = values[0].decode("ascii").split(";")
    except UnicodeDecodeError:
        raise MultipartRejection(400, "MULTIPART_CONTENT_TYPE_REJECTED") from None
    if parts[0].strip().lower() != "multipart/form-data" or len(parts) != 2:
        raise MultipartRejection(400, "MULTIPART_CONTENT_TYPE_REJECTED")
    key, separator, value = parts[1].strip().partition("=")
    if key.lower() != "boundary" or not separator:
        raise MultipartRejection(400, "MULTIPART_CONTENT_TYPE_REJECTED")
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    if re.fullmatch(r"[A-Za-z0-9'()+_,./:=?-]{1,70}", value) is None:
        raise MultipartRejection(400, "MULTIPART_CONTENT_TYPE_REJECTED")
    return value.encode("ascii")


class MultipartStreamGuard:
    """Validate boundaries and counts while retaining only small parser fragments."""

    def __init__(self, policy: MultipartPolicy, boundary: bytes) -> None:
        self.policy = policy
        self.marker = b"--" + boundary
        self.delimiter = CRLF + self.marker
        self.state = "start"
        self.parts = 0
        self.fields = 0
        self.files = 0
        self._part_kind = ""
        self._part_disposition = False
        self._part_header_bytes = 0
        self._part_header_fields = 0
        self._part_body_bytes = 0
        self._buffer = bytearray()

    def _count_payload(self, data: bytes | bytearray) -> None:
        if not data:
            return
        self._part_body_bytes += len(data)
        limit = (
            self.policy.max_file_bytes if self._part_kind == "file" else self.policy.max_field_bytes
        )
        if self._part_body_bytes > limit:
            raise MultipartRejection(413, "MULTIPART_LIMIT_EXCEEDED")

    def _readline(self, final: bool) -> bytes | None:
        index = self._buffer.find(CRLF)
        if index < 0:
            for position, value in enumerate(self._buffer):
                if value == 10 and (position == 0 or self._buffer[position - 1] != 13):
                    raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
                if (
                    value == 13
                    and position + 1 < len(self._buffer)
                    and self._buffer[position + 1] != 10
                ):
                    raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
            if len(self._buffer) > self.policy.max_header_bytes:
                raise MultipartRejection(413, "MULTIPART_LIMIT_EXCEEDED")
            if final:
                raise MultipartRejection(400, "MULTIPART_TRUNCATED")
            return None
        end = index + len(CRLF)
        line = bytes(self._buffer[:end])
        del self._buffer[:end]
        if any(value < 32 or value == 127 for value in line[:-2]):
            raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
        return line

    def _next_part(self) -> None:
        self.parts += 1
        if self.parts > self.policy.max_parts:
            raise MultipartRejection(413, "MULTIPART_LIMIT_EXCEEDED")
        self._part_disposition = False
        self._part_header_bytes = 0
        self._part_header_fields = 0
        self._part_body_bytes = 0
        self._part_kind = ""
        self.state = "headers"

    def _parse_disposition(self, line: bytes) -> None:
        if self._part_disposition:
            raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
        match = re.fullmatch(
            rb'Content-Disposition: form-data; name="([^"]+)"(?:; filename="([^"]+)")?',
            line[:-2],
        )
        if match is None:
            raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
        self._part_disposition = True
        if match.group(2) is None:
            self._part_kind = "field"
            self.fields += 1
            if self.fields > self.policy.max_fields:
                raise MultipartRejection(413, "MULTIPART_LIMIT_EXCEEDED")
        else:
            self._part_kind = "file"
            self.files += 1
            if self.files > self.policy.max_files:
                raise MultipartRejection(413, "MULTIPART_LIMIT_EXCEEDED")

    def _headers(self, final: bool) -> None:
        while self.state == "headers":
            line = self._readline(final)
            if line is None:
                return
            self._part_header_bytes += len(line)
            if self._part_header_bytes > self.policy.max_header_bytes:
                raise MultipartRejection(413, "MULTIPART_LIMIT_EXCEEDED")
            if line == CRLF:
                if not self._part_disposition:
                    raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
                self.state = "body"
                return
            self._part_header_fields += 1
            if self._part_header_fields > self.policy.max_header_fields:
                raise MultipartRejection(413, "MULTIPART_LIMIT_EXCEEDED")
            if line.lower().startswith(b"content-disposition:"):
                self._parse_disposition(line)

    def _body(self, final: bool) -> None:
        while self.state == "body":
            index = self._buffer.find(self.delimiter)
            if index < 0:
                keep = len(self.delimiter) + 4
                if len(self._buffer) > keep:
                    self._count_payload(self._buffer[:-keep])
                    del self._buffer[:-keep]
                if final:
                    self._buffer.clear()
                    raise MultipartRejection(400, "MULTIPART_TRUNCATED")
                return
            suffix_start = index + len(self.delimiter)
            if len(self._buffer) < suffix_start + 2:
                if final:
                    raise MultipartRejection(400, "MULTIPART_TRUNCATED")
                self._count_payload(self._buffer[:index])
                del self._buffer[:index]
                return
            suffix = self._buffer[suffix_start : suffix_start + 2]
            if suffix == CRLF:
                closing = False
            elif suffix == b"--":
                if len(self._buffer) < suffix_start + 4:
                    if final:
                        raise MultipartRejection(400, "MULTIPART_TRUNCATED")
                    self._count_payload(self._buffer[:index])
                    del self._buffer[:index]
                    return
                if self._buffer[suffix_start : suffix_start + 4] != b"--" + CRLF:
                    self._count_payload(self._buffer[: index + 1])
                    del self._buffer[: index + 1]
                    continue
                closing = True
            else:
                self._count_payload(self._buffer[: index + 1])
                del self._buffer[: index + 1]
                continue
            self._count_payload(self._buffer[:index])
            del self._buffer[: suffix_start + (4 if closing else 2)]
            if closing:
                if self.parts < 1:
                    raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
                self.state = "done"
                if self._buffer:
                    raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
                return
            self._next_part()

    def feed(self, data: bytes, *, final: bool) -> None:
        """Validate one decoded chunk without changing its bytes."""
        if not isinstance(data, bytes):
            raise TypeError("Multipart chunks must be bytes")
        if self.state == "done":
            if data:
                raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
            return
        if self.state == "failed":
            raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
        try:
            self._buffer.extend(data)
            while self.state != "done":
                previous_position = (self.state, self.parts, len(self._buffer))
                if self.state == "start":
                    line = self._readline(final)
                    if line is None:
                        break
                    if line != self.marker + CRLF:
                        raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
                    self._next_part()
                if self.state == "headers":
                    self._headers(final)
                if self.state == "body":
                    self._body(final)
                if (self.state, self.parts, len(self._buffer)) == previous_position:
                    break
            if final and self.state != "done":
                raise MultipartRejection(400, "MULTIPART_TRUNCATED")
            if final and self._buffer:
                raise MultipartRejection(400, "MULTIPART_FORMAT_REJECTED")
        except Exception:
            self.state = "failed"
            raise
