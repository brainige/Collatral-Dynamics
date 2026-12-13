import json

import pytest
from pydantic import BaseModel, ConfigDict

import backend.security.bounded_json as bounded_json
from backend.security.bounded_json import (
    MAX_DEPTH,
    MAX_ITEMS,
    MAX_STRING_BYTES,
    JsonRejection,
    decode_json,
)


class StrictPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    count: int


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def nested_list(depth: int):
    value = 0
    for _ in range(depth - 1):
        value = [value]
    return value


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        (True, True),
        (123, 123),
        ("safe", "safe"),
        ({"ok": [1, 2, 3]}, {"ok": [1, 2, 3]}),
    ],
)
def test_valid_json_values(value, expected):
    assert decode_json(encode(value)) == expected


@pytest.mark.parametrize(
    "body",
    [
        b"\xef\xbb\xbf{}",
        b"\xff",
        b"{",
        b"",
    ],
)
def test_invalid_utf8_bom_and_syntax_are_rejected(body):
    with pytest.raises(JsonRejection) as caught:
        decode_json(body)
    assert caught.value.code in {"JSON_UTF8_REJECTED", "JSON_INVALID"}


@pytest.mark.parametrize(
    "body",
    [
        b'{"x":1,"x":2}',
        b'{"outer":{"x":1,"x":2}}',
    ],
)
def test_duplicate_keys_are_rejected_at_every_depth(body):
    with pytest.raises(JsonRejection) as caught:
        decode_json(body)
    assert caught.value.code == "DUPLICATE_JSON_KEY"
    assert "outer" not in str(caught.value)


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_every_non_finite_number_is_rejected(literal):
    with pytest.raises(JsonRejection) as caught:
        decode_json(literal.encode("ascii"))
    assert caught.value.code == "NON_FINITE_NUMBER"


def test_depth_uses_root_as_level_one():
    assert decode_json(encode(nested_list(MAX_DEPTH))) is not None
    with pytest.raises(JsonRejection) as caught:
        decode_json(encode(nested_list(MAX_DEPTH + 1)))
    assert caught.value.code == "INPUT_NESTING_TOO_DEEP"


def test_item_count_includes_root_and_every_array_element():
    assert len(decode_json(encode([0] * (MAX_ITEMS - 1)))) == MAX_ITEMS - 1
    with pytest.raises(JsonRejection) as caught:
        decode_json(encode([0] * MAX_ITEMS))
    assert caught.value.code == "JSON_LIMIT_EXCEEDED"


def test_item_count_includes_root_and_every_object_member():
    value = {str(index): 0 for index in range(MAX_ITEMS - 1)}
    assert len(decode_json(encode(value))) == MAX_ITEMS - 1
    value["overflow"] = 0
    with pytest.raises(JsonRejection) as caught:
        decode_json(encode(value))
    assert caught.value.code == "JSON_LIMIT_EXCEEDED"


def test_string_limit_is_decoded_utf8_bytes_not_characters():
    value = "€" * (MAX_STRING_BYTES // 3)
    assert decode_json(encode(value)) == value
    with pytest.raises(JsonRejection) as caught:
        decode_json(encode(value + "€"))
    assert caught.value.code == "JSON_LIMIT_EXCEEDED"


def test_object_keys_use_the_same_utf8_byte_limit():
    key = "é" * (MAX_STRING_BYTES // 2)
    assert decode_json(encode({key: 1})) == {key: 1}
    with pytest.raises(JsonRejection) as caught:
        decode_json(encode({key + "é": 1}))
    assert caught.value.code == "JSON_LIMIT_EXCEEDED"


def test_route_model_validation_rejects_unknown_fields_without_echoing_input():
    body = b'{"name":"private-canary","count":1,"unknown":"do-not-echo"}'
    with pytest.raises(JsonRejection) as caught:
        decode_json(body, StrictPayload)
    assert caught.value.code == "REQUEST_SCHEMA_REJECTED"
    assert "private-canary" not in str(caught.value)
    assert "do-not-echo" not in str(caught.value)


def test_route_model_validation_returns_the_validated_model():
    result = decode_json(b'{"name":"ok","count":2}', StrictPayload)
    assert isinstance(result, StrictPayload)
    assert result.name == "ok"
    assert result.count == 2


def test_item_and_string_limits_fail_before_object_materialisation(monkeypatch):
    calls = []
    original_loads = bounded_json.json.loads

    def tracking_loads(*args, **kwargs):
        calls.append(args[0])
        return original_loads(*args, **kwargs)

    monkeypatch.setattr(bounded_json.json, "loads", tracking_loads)
    with pytest.raises(JsonRejection) as caught:
        decode_json(encode([0] * MAX_ITEMS))
    assert caught.value.code == "JSON_LIMIT_EXCEEDED"
    assert calls == []

    escaped_euro = chr(92) + "u20AC"
    oversized = ('"' + escaped_euro * (MAX_STRING_BYTES // 3 + 1) + '"').encode()
    with pytest.raises(JsonRejection) as caught:
        decode_json(oversized)
    assert caught.value.code == "JSON_LIMIT_EXCEEDED"
    assert calls == []

    assert decode_json(encode({"ok": [1, 2]})) == {"ok": [1, 2]}
    assert len(calls) == 1


def test_escaped_surrogate_pairs_and_malformed_escapes_are_preflighted(monkeypatch):
    calls = []
    original_loads = bounded_json.json.loads

    def tracking_loads(*args, **kwargs):
        calls.append(args[0])
        return original_loads(*args, **kwargs)

    monkeypatch.setattr(bounded_json.json, "loads", tracking_loads)
    high = chr(92) + "uD83D"
    low = chr(92) + "uDE00"
    pair = high + low
    assert decode_json(('"' + pair + '"').encode()) == "😀"
    assert len(calls) == 1

    with pytest.raises(JsonRejection) as caught:
        decode_json(('"' + high + '"').encode())
    assert caught.value.code == "JSON_INVALID"
    assert len(calls) == 1

    with pytest.raises(JsonRejection) as caught:
        decode_json(b'"\\x"')
    assert caught.value.code == "JSON_INVALID"
    assert len(calls) == 1


def test_scalar_heavy_preflight_does_not_copy_input_suffixes():
    slices = []

    class TrackingText(str):
        def __getitem__(self, key):
            if isinstance(key, slice):
                slices.append(key)
            return super().__getitem__(key)

    body = TrackingText("[true,false,null,1,2,3,4,5]")
    bounded_json._Preflight(body).parse()
    assert slices == []


def test_scalar_below_depth_limit_never_reaches_object_materialisation(monkeypatch):
    calls = []
    original_loads = bounded_json.json.loads

    def tracking_loads(*args, **kwargs):
        calls.append(args[0])
        return original_loads(*args, **kwargs)

    monkeypatch.setattr(bounded_json.json, "loads", tracking_loads)
    with pytest.raises(JsonRejection) as caught:
        decode_json(encode(nested_list(MAX_DEPTH + 1)))
    assert caught.value.code == "INPUT_NESTING_TOO_DEEP"
    assert calls == []
