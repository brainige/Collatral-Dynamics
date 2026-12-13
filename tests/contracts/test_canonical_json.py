import math
import struct

import pytest

from contracts.models.common import canonical_json_bytes

RFC_NUMBER_VECTORS = {
    "0000000000000000": "0",
    "8000000000000000": "0",
    "0000000000000001": "5e-324",
    "8000000000000001": "-5e-324",
    "7fefffffffffffff": "1.7976931348623157e+308",
    "ffefffffffffffff": "-1.7976931348623157e+308",
    "4340000000000000": "9007199254740992",
    "c340000000000000": "-9007199254740992",
    "4430000000000000": "295147905179352830000",
    "44b52d02c7e14af5": "9.999999999999997e+22",
    "44b52d02c7e14af6": "1e+23",
    "44b52d02c7e14af7": "1.0000000000000001e+23",
    "444b1ae4d6e2ef4e": "999999999999999700000",
    "444b1ae4d6e2ef4f": "999999999999999900000",
    "444b1ae4d6e2ef50": "1e+21",
    "3eb0c6f7a0b5ed8c": "9.999999999999997e-7",
    "3eb0c6f7a0b5ed8d": "0.000001",
    "41b3de4355555553": "333333333.3333332",
    "41b3de4355555554": "333333333.33333325",
    "41b3de4355555555": "333333333.3333333",
    "41b3de4355555556": "333333333.3333334",
    "41b3de4355555557": "333333333.33333343",
    "becbf647612f3696": "-0.0000033333333333333333",
    "43143ff3c1cb0959": "1424953923781206.2",
}


@pytest.mark.parametrize(("bits", "expected"), RFC_NUMBER_VECTORS.items())
def test_rfc_8785_number_vectors(bits, expected):
    value = struct.unpack(">d", bytes.fromhex(bits))[0]
    assert canonical_json_bytes(value).decode("utf-8") == expected


def test_rfc_8785_sorts_raw_property_names_as_utf16_code_units():
    value = {
        "€": "Euro Sign",
        chr(13): "Carriage Return",
        "דּ": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "😀": "Emoji: Grinning Face",
        chr(0x80): "Control",
        "ö": "Latin Small Letter O With Diaeresis",
    }
    expected_keys = [
        chr(13),
        "1",
        chr(0x80),
        "ö",
        "€",
        "😀",
        "דּ",
    ]
    expected = (
        "{"
        + ",".join(
            canonical_json_bytes(key).decode("utf-8")
            + ":"
            + canonical_json_bytes(value[key]).decode("utf-8")
            for key in expected_keys
        )
        + "}"
    )
    assert canonical_json_bytes(value).decode("utf-8") == expected


def test_rfc_8785_preserves_strings_and_escapes_only_required_characters():
    backslash = chr(92)
    value = {
        "string": "€$" + chr(15) + chr(10) + "A'B" + chr(34) + backslash + '"/',
        "literals": [None, True, False],
    }
    expected = (
        '{"literals":[null,true,false],"string":"€$'
        + backslash
        + "u000f"
        + backslash
        + "nA'B"
        + backslash
        + '"'
        + backslash
        + backslash
        + backslash
        + '"/"}'
    )
    assert canonical_json_bytes(value).decode("utf-8") == expected
    assert canonical_json_bytes("e" + chr(0x301)) != canonical_json_bytes("é")


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
def test_rfc_8785_rejects_non_finite_numbers(value):
    with pytest.raises(ValueError, match="finite"):
        canonical_json_bytes(value)


def test_rfc_8785_rejects_lone_surrogates():
    with pytest.raises(ValueError, match="Unicode"):
        canonical_json_bytes({chr(0xD800): "invalid"})
    with pytest.raises(ValueError, match="Unicode"):
        canonical_json_bytes(chr(0xD800))
