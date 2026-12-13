"""Strict JSON decoding for bounded local request bodies."""

from __future__ import annotations

import json
import math
import re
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


_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:[.][0-9]+)?(?:[eE][+-]?[0-9]+)?", re.ASCII)
_HEX = frozenset("0123456789abcdefABCDEF")
_ESCAPE = chr(92)
_QUOTE = chr(34)
_SIMPLE_ESCAPES = {
    _QUOTE: 1,
    _ESCAPE: 1,
    "/": 1,
    "b": 1,
    "f": 1,
    "n": 1,
    "r": 1,
    "t": 1,
}


def _utf8_length(codepoint: int) -> int:
    if codepoint <= 0x7F:
        return 1
    if codepoint <= 0x7FF:
        return 2
    if codepoint <= 0xFFFF:
        return 3
    return 4


class _Preflight:
    """Validate structure and resource use before building a JSON object graph."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.position = 0
        self.items = 1

    def _skip(self) -> None:
        while self.position < len(self.text) and ord(self.text[self.position]) in {9, 10, 13, 32}:
            self.position += 1

    def _delimiter(self, position: int) -> bool:
        if position == len(self.text):
            return True
        character = self.text[position]
        return character in {",", "]", "}"} or ord(character) in {9, 10, 13, 32}

    def _count_item(self) -> None:
        self.items += 1
        if self.items > MAX_ITEMS:
            raise JsonRejection("JSON_LIMIT_EXCEEDED")

    def _hex4(self) -> int:
        digits = self.text[self.position : self.position + 4]
        if len(digits) != 4 or any(character not in _HEX for character in digits):
            raise JsonRejection("JSON_INVALID")
        self.position += 4
        return int(digits, 16)

    def _string(self) -> None:
        if self.position >= len(self.text) or self.text[self.position] != _QUOTE:
            raise JsonRejection("JSON_INVALID")
        self.position += 1
        decoded_bytes = 0
        while self.position < len(self.text):
            character = self.text[self.position]
            self.position += 1
            if character == _QUOTE:
                return
            if character == _ESCAPE:
                if self.position >= len(self.text):
                    raise JsonRejection("JSON_INVALID")
                escape = self.text[self.position]
                self.position += 1
                if escape == "u":
                    codepoint = self._hex4()
                    if 0xD800 <= codepoint <= 0xDBFF:
                        if not self.text.startswith(_ESCAPE + "u", self.position):
                            raise JsonRejection("JSON_INVALID")
                        self.position += 2
                        low = self._hex4()
                        if not 0xDC00 <= low <= 0xDFFF:
                            raise JsonRejection("JSON_INVALID")
                        codepoint = 0x10000 + ((codepoint - 0xD800) << 10) + low - 0xDC00
                    elif 0xDC00 <= codepoint <= 0xDFFF:
                        raise JsonRejection("JSON_INVALID")
                    decoded_bytes += _utf8_length(codepoint)
                elif escape in _SIMPLE_ESCAPES:
                    decoded_bytes += 1
                else:
                    raise JsonRejection("JSON_INVALID")
            else:
                codepoint = ord(character)
                if codepoint < 0x20:
                    raise JsonRejection("JSON_INVALID")
                decoded_bytes += _utf8_length(codepoint)
            if decoded_bytes > MAX_STRING_BYTES:
                raise JsonRejection("JSON_LIMIT_EXCEEDED")
        raise JsonRejection("JSON_INVALID")

    def _atom(self) -> None:
        for literal in ("-Infinity", "Infinity", "NaN"):
            if self.text.startswith(literal, self.position) and self._delimiter(
                self.position + len(literal)
            ):
                raise JsonRejection("NON_FINITE_NUMBER")
        for literal in ("true", "false", "null"):
            if self.text.startswith(literal, self.position) and self._delimiter(
                self.position + len(literal)
            ):
                self.position += len(literal)
                return
        match = _NUMBER.match(self.text, self.position)
        if match is None or not self._delimiter(match.end()):
            raise JsonRejection("JSON_INVALID")
        token = match.group(0)
        if any(character in token for character in (".", "e", "E")):
            try:
                finite = math.isfinite(float(token))
            except ValueError, OverflowError:
                finite = True
            if not finite:
                raise JsonRejection("NON_FINITE_NUMBER")
        self.position = match.end()

    def _value(self, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise JsonRejection("INPUT_NESTING_TOO_DEEP")
        self._skip()
        if self.position >= len(self.text):
            raise JsonRejection("JSON_INVALID")
        character = self.text[self.position]
        if character == "{":
            self._object(depth)
        elif character == "[":
            self._array(depth)
        elif character == _QUOTE:
            self._string()
        else:
            self._atom()

    def _object(self, depth: int) -> None:
        self.position += 1
        self._skip()
        if self.position < len(self.text) and self.text[self.position] == "}":
            self.position += 1
            return
        while True:
            self._skip()
            self._string()
            self._count_item()
            self._skip()
            if self.position >= len(self.text) or self.text[self.position] != ":":
                raise JsonRejection("JSON_INVALID")
            self.position += 1
            self._value(depth + 1)
            self._skip()
            if self.position < len(self.text) and self.text[self.position] == ",":
                self.position += 1
                continue
            if self.position < len(self.text) and self.text[self.position] == "}":
                self.position += 1
                return
            raise JsonRejection("JSON_INVALID")

    def _array(self, depth: int) -> None:
        self.position += 1
        self._skip()
        if self.position < len(self.text) and self.text[self.position] == "]":
            self.position += 1
            return
        while True:
            self._count_item()
            self._value(depth + 1)
            self._skip()
            if self.position < len(self.text) and self.text[self.position] == ",":
                self.position += 1
                continue
            if self.position < len(self.text) and self.text[self.position] == "]":
                self.position += 1
                return
            raise JsonRejection("JSON_INVALID")

    def parse(self) -> None:
        self._value(1)
        self._skip()
        if self.position != len(self.text):
            raise JsonRejection("JSON_INVALID")


def _preflight(text: str) -> None:
    _Preflight(text).parse()


def decode_json(body: bytes, model: type[Any] | None = None) -> Any:
    """Decode bounded JSON without accepting Python's permissive extensions."""
    if body.startswith(bytes.fromhex("efbbbf")):
        raise JsonRejection("JSON_UTF8_REJECTED")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise JsonRejection("JSON_UTF8_REJECTED") from None
    _preflight(text)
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
