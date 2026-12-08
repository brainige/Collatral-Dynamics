"""Safe response envelopes, security headers, and raw HTTP encoding."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from http import HTTPStatus

from contracts.api.errors import ApiErrorResponse, error_message_for_code

_CRLF = bytes.fromhex("0d0a")
_CSP = (
    b"default-src 'self'; script-src 'self'; style-src 'self'; "
    b"img-src 'self' data:; font-src 'self'; connect-src 'self'; "
    b"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)
SESSION_COOKIE_NAME = "__Host-collatral_session"
_SESSION_COOKIE = re.compile(
    rf"{SESSION_COOKIE_NAME}=[A-Za-z0-9_-]{{43}}; Path=/; HttpOnly; Secure; "
    r"SameSite=Strict; Max-Age=([0-9]{1,5})"
)


def build_session_cookie(session_id: str, max_age: int) -> bytes:
    """Build the one cookie that may cross the response boundary."""
    if (
        re.fullmatch(r"[A-Za-z0-9_-]{43}", session_id) is None
        or isinstance(max_age, bool)
        or not isinstance(max_age, int)
        or not 1 <= max_age <= 43_200
    ):
        raise ValueError("Invalid local session cookie")
    return (
        f"{SESSION_COOKIE_NAME}={session_id}; Path=/; HttpOnly; Secure; "
        f"SameSite=Strict; Max-Age={max_age}"
    ).encode("ascii")


def clear_session_cookie() -> bytes:
    return (f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0").encode(
        "ascii"
    )


def is_safe_session_cookie(value: bytes) -> bool:
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError:
        return False
    if value == clear_session_cookie():
        return True
    match = _SESSION_COOKIE.fullmatch(text)
    return match is not None and 1 <= int(match.group(1)) <= 43_200


@dataclass(frozen=True)
class ResponseSpec:
    status: int
    headers: tuple[tuple[bytes, bytes], ...]
    body: bytes


def security_headers() -> tuple[tuple[bytes, bytes], ...]:
    """Return the mandatory response headers without Content-Length."""
    return (
        (b"content-security-policy", _CSP),
        (b"x-content-type-options", b"nosniff"),
        (b"referrer-policy", b"no-referrer"),
        (b"cross-origin-resource-policy", b"same-origin"),
        (b"cache-control", b"no-store"),
        (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    )


def build_error_response(status: int, code: str, *, method: str = "GET") -> ResponseSpec:
    """Build a fixed ApiErrorResponse with empty details."""
    payload = ApiErrorResponse.model_validate(
        {
            "error": {
                "code": code,
                "message": error_message_for_code(code),
                "details": {},
            }
        }
    )
    body = json.dumps(payload.model_dump(mode="json"), separators=(",", ":")).encode("utf-8")
    return build_response(status, body, method=method)


def build_response(
    status: int,
    body: bytes,
    *,
    content_type: bytes = b"application/json",
    method: str = "GET",
    set_cookie: bytes | None = None,
) -> ResponseSpec:
    """Build a finite response with an actual byte length."""
    if not 200 <= status <= 599 or status in {204, 304}:
        raise ValueError("Unsupported response status for this transport policy")
    if not isinstance(body, bytes):
        raise TypeError("Response body must be bytes")
    if not content_type or any(value < 32 or value > 126 for value in content_type):
        raise ValueError("Unsafe response content type")
    headers = [
        *security_headers(),
        (b"content-type", content_type),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"connection", b"close"),
    ]
    if set_cookie is not None:
        if not is_safe_session_cookie(set_cookie):
            raise ValueError("Unsafe session cookie")
        headers.append((b"set-cookie", set_cookie))
    return ResponseSpec(status, tuple(headers), b"" if method == "HEAD" else body)


def encode_http_response(response: ResponseSpec) -> bytes:
    """Encode one HTTP/1.1 response for a protocol-level terminal response."""
    try:
        reason = HTTPStatus(response.status).phrase.encode("ascii")
    except ValueError:
        reason = b"Error"
    lines = [b"HTTP/1.1 " + str(response.status).encode("ascii") + b" " + reason]
    lines.extend(name + b": " + value for name, value in response.headers)
    return _CRLF.join(lines) + _CRLF + _CRLF + response.body
