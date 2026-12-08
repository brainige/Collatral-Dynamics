"""Strict JSON decoding for bounded local request bodies."""

from __future__ import annotations

import json
import math
from typing import Any

from pydantic import BaseModel, ValidationError

MAX_DEPTH = 64
MAX_ITEMS = 100_000
MAX_STRING_BYTES = 1024 * 1024


class JsonRejection(ValueError):
    """A safe, stable JSON rejection with no request data."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise JsonRejection("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _reject_constant(_value: str) -> Any:
    raise JsonRejection("NON_FINITE_NUMBER")


def _check_string(value: str) -> None:
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise JsonRejection("JSON_INVALID") from None
    if len(encoded) > MAX_STRING_BYTES:
        raise JsonRejection("JSON_LIMIT_EXCEEDED")


def _check_limits(value: Any) -> None:
    items = 1
    pending = [(value, 1)]
    while pending:
        current, depth = pending.pop()
        if depth > MAX_DEPTH:
            raise JsonRejection("INPUT_NESTING_TOO_DEEP")
        if isinstance(current, dict):
            for key, item in current.items():
                _check_string(key)
                items += 1
                if items > MAX_ITEMS:
                    raise JsonRejection("JSON_LIMIT_EXCEEDED")
                pending.append((item, depth + 1))
        elif isinstance(current, list):
            items += len(current)
            if items > MAX_ITEMS:
                raise JsonRejection("JSON_LIMIT_EXCEEDED")
            pending.extend((item, depth + 1) for item in current)
        elif isinstance(current, str):
            _check_string(current)
        elif isinstance(current, float) and not math.isfinite(current):
            raise JsonRejection("NON_FINITE_NUMBER")


def _preflight_depth(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == chr(92):
                escaped = True
            elif character == chr(34):
                in_string = False
            continue
        if character == chr(34):
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise JsonRejection("INPUT_NESTING_TOO_DEEP")
        elif character in "]}" and depth > 0:
            depth -= 1


def decode_json(body: bytes, model: type[Any] | None = None) -> Any:
    """Decode bounded JSON without accepting Python's permissive extensions."""
    if body.startswith(bytes.fromhex("efbbbf")):
        raise JsonRejection("JSON_UTF8_REJECTED")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise JsonRejection("JSON_UTF8_REJECTED") from None
    _preflight_depth(text)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_constant,
        )
    except JsonRejection:
        raise
    except RecursionError:
        raise JsonRejection("INPUT_NESTING_TOO_DEEP") from None
    except ValueError, OverflowError:
        raise JsonRejection("JSON_INVALID") from None
    _check_limits(value)
    if model is None:
        return value
    if (
        not isinstance(model, type)
        or not issubclass(model, BaseModel)
        or model.model_config.get("extra") != "forbid"
    ):
        raise JsonRejection("SECURITY_CONFIG_UNSUPPORTED")
    try:
        return model.model_validate(value)
    except ValidationError:
        raise JsonRejection("REQUEST_SCHEMA_REJECTED") from None
