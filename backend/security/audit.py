"""Bounded, allowlist-only security telemetry."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

_SAFE_CODE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_SAFE_METHOD = re.compile(r"^[A-Z][A-Z0-9_-]{0,63}$")
_MAX_AUDIT_RECORDS = 10_000
_MAX_NUMBER = 1_000_000_000


@dataclass(frozen=True)
class AuditRecord:
    event_name: str
    fields: Mapping[str, Any]


class SecurityAudit:
    """Keep a bounded local record without accepting arbitrary request data."""

    def __init__(self, max_records: int = 1000) -> None:
        if isinstance(max_records, bool) or not 1 <= max_records <= _MAX_AUDIT_RECORDS:
            raise ValueError("Audit capacity must be between 1 and 10000")
        self._records: deque[AuditRecord] = deque(maxlen=max_records)

    @property
    def records(self) -> tuple[AuditRecord, ...]:
        return tuple(self._records)

    def record(
        self,
        event_name: str,
        *,
        code: str,
        method: str | None = None,
        route_id: str | None = None,
        status: int | None = None,
        observed: int | None = None,
        limit: int | None = None,
    ) -> None:
        """Record only stable codes and bounded numeric metadata."""
        text_values = {
            "event_name": event_name,
            "code": code,
            "route_id": route_id,
        }
        for value in text_values.values():
            if value is not None and _SAFE_CODE.fullmatch(value) is None:
                raise ValueError("Audit text must be a stable uppercase code")
        if method is not None and _SAFE_METHOD.fullmatch(method) is None:
            raise ValueError("Audit method must be an uppercase HTTP token")
        if status is not None and (
            isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599
        ):
            raise ValueError("Audit status is outside the HTTP range")
        for value in (observed, limit):
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= _MAX_NUMBER
            ):
                raise ValueError("Audit counts must be bounded non-negative integers")
        fields: dict[str, Any] = {"code": code}
        optional = {
            "method": method,
            "route_id": route_id,
            "status": status,
            "observed": observed,
            "limit": limit,
        }
        fields.update({key: value for key, value in optional.items() if value is not None})
        self._records.append(AuditRecord(event_name, MappingProxyType(fields)))
