import json
import math
import re
from typing import Annotated, Any, Literal

from pydantic import Field, JsonValue, StringConstraints, WithJsonSchema, field_validator

from contracts.models.base import JSON_SAFE_INT_MAX, ContractModel, Int64String

# ISO 4217 List One, published 2026-09-17 by SIX Financial Information.
# https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-one.xml
type CurrencyCode = Literal[
    "AED",
    "AFN",
    "ALL",
    "AMD",
    "AOA",
    "ARS",
    "AUD",
    "AWG",
    "AZN",
    "BAM",
    "BBD",
    "BDT",
    "BHD",
    "BIF",
    "BMD",
    "BND",
    "BOB",
    "BOV",
    "BRL",
    "BSD",
    "BTN",
    "BWP",
    "BYN",
    "BZD",
    "CAD",
    "CDF",
    "CHE",
    "CHF",
    "CHW",
    "CLF",
    "CLP",
    "CNY",
    "COP",
    "COU",
    "CRC",
    "CUP",
    "CVE",
    "CZK",
    "DJF",
    "DKK",
    "DOP",
    "DZD",
    "EGP",
    "ERN",
    "ETB",
    "EUR",
    "FJD",
    "FKP",
    "GBP",
    "GEL",
    "GHS",
    "GIP",
    "GMD",
    "GNF",
    "GTQ",
    "GYD",
    "HKD",
    "HNL",
    "HTG",
    "HUF",
    "IDR",
    "ILS",
    "INR",
    "IQD",
    "IRR",
    "ISK",
    "JMD",
    "JOD",
    "JPY",
    "KES",
    "KGS",
    "KHR",
    "KMF",
    "KPW",
    "KRW",
    "KWD",
    "KYD",
    "KZT",
    "LAK",
    "LBP",
    "LKR",
    "LRD",
    "LSL",
    "LYD",
    "MAD",
    "MDL",
    "MGA",
    "MKD",
    "MMK",
    "MNT",
    "MOP",
    "MRU",
    "MUR",
    "MVR",
    "MWK",
    "MXN",
    "MXV",
    "MYR",
    "MZN",
    "NAD",
    "NGN",
    "NIO",
    "NOK",
    "NPR",
    "NZD",
    "OMR",
    "PAB",
    "PEN",
    "PGK",
    "PHP",
    "PKR",
    "PLN",
    "PYG",
    "QAR",
    "RON",
    "RSD",
    "RUB",
    "RWF",
    "SAR",
    "SBD",
    "SCR",
    "SDG",
    "SEK",
    "SGD",
    "SHP",
    "SLE",
    "SOS",
    "SRD",
    "SSP",
    "STN",
    "SVC",
    "SYP",
    "SZL",
    "THB",
    "TJS",
    "TMT",
    "TND",
    "TOP",
    "TRY",
    "TTD",
    "TWD",
    "TZS",
    "UAH",
    "UGX",
    "USD",
    "USN",
    "UYI",
    "UYU",
    "UYW",
    "UZS",
    "VED",
    "VES",
    "VND",
    "VUV",
    "WST",
    "XAD",
    "XAF",
    "XAG",
    "XAU",
    "XBA",
    "XBB",
    "XBC",
    "XBD",
    "XCD",
    "XCG",
    "XDR",
    "XOF",
    "XPD",
    "XPF",
    "XPT",
    "XSU",
    "XTS",
    "XUA",
    "XXX",
    "YER",
    "ZAR",
    "ZMW",
    "ZWG",
]
type JsonObject = Annotated[
    dict[str, JsonValue],
    WithJsonSchema({"x-safe-json-schema": "SafeJsonObject"}),
]
type ProviderJsonValue = Annotated[
    JsonValue,
    WithJsonSchema({"x-safe-json-schema": "ProviderJsonValue0"}),
]
type ProviderJsonObject = Annotated[
    dict[str, JsonValue],
    WithJsonSchema({"x-safe-json-schema": "ProviderJsonObject"}),
]
type SafeChatContent = Annotated[
    str,
    StringConstraints(min_length=1, max_length=100_000),
    WithJsonSchema({"x-safe-json-schema": "SafeChatContent"}),
]
_SECRET_KEYS = {
    "apikey",
    "authorization",
    "clientsecret",
    "cookie",
    "credential",
    "credentials",
    "password",
    "privatekey",
    "secret",
    "secretkey",
    "sessiontoken",
    "setcookie",
    "token",
}
_SECRET_KEY_SUFFIXES = (
    "accesskey",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "credentials",
    "password",
    "privatekey",
    "secret",
    "secretkey",
    "sessionkey",
    "token",
)
_PROVIDER_HEADER_KEYS = {"headers", "requestheaders", "responseheaders"}
_AMBIGUOUS_CREDENTIAL_KEYS = {"auth", "key"}
_AMBIGUOUS_CREDENTIAL_TEXT_PATTERN = re.compile(r"(?i)\b(?:key|auth)\s*[:=]\s*\S+")
_CREDENTIAL_TEXT_PATTERN = re.compile(
    r"(?i)(?:\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|"
    r"session[_ -]?(?:token|key)|authorization|password|secret|secret[_ -]?key|"
    r"client[_ -]?secret(?:[_ -]?key)?|token|credentials?|cookie|private[_ -]?key|"
    r"set[_ -]?cookie)"
    r"\b\s*[:=]\s*\S+|\bBearer\s+[A-Za-z0-9._~+/=-]{8,}|-----BEGIN[^-]+PRIVATE KEY-----)"
)


def validate_safe_json(
    value: JsonValue,
    *,
    reject_secret_keys: bool = True,
    reject_header_sets: bool = False,
    reject_ambiguous_credentials: bool = False,
) -> None:
    """Bound generic JSON and reject credentials or provider header material."""
    pending = [(value, 0)]
    visited = 0
    while pending:
        current, depth = pending.pop()
        visited += 1
        if visited > 10_000 or depth > 32:
            raise ValueError("JSON exceeds its node or nesting limit")
        if isinstance(current, bool) or current is None:
            continue
        if isinstance(current, int):
            if abs(current) > 2**53 - 1:
                raise ValueError("Large JSON integers must use an explicit decimal-string field")
        elif isinstance(current, float):
            if not math.isfinite(current):
                raise ValueError("JSON numbers must be finite")
            if current.is_integer() and abs(current) > JSON_SAFE_INT_MAX:
                raise ValueError("Large JSON integers must use an explicit decimal-string field")
        elif isinstance(current, str):
            if len(current) > 100_000:
                raise ValueError("JSON text exceeds its length limit")
            if reject_secret_keys and _CREDENTIAL_TEXT_PATTERN.search(current):
                raise ValueError("Credential-bearing text is forbidden")
            if reject_ambiguous_credentials and _AMBIGUOUS_CREDENTIAL_TEXT_PATTERN.search(current):
                raise ValueError("Credential-bearing text is forbidden")
        elif isinstance(current, list):
            if len(current) > 10_000:
                raise ValueError("JSON array exceeds its item limit")
            pending.extend((item, depth + 1) for item in current)
        elif isinstance(current, dict):
            if len(current) > 1_000:
                raise ValueError("JSON object exceeds its field limit")
            for key, item in current.items():
                normalized = re.sub(r"[^a-z0-9]", "", key.lower())
                if reject_header_sets and normalized in _PROVIDER_HEADER_KEYS:
                    raise ValueError(f"Provider header sets are forbidden: {key}")
                if reject_ambiguous_credentials and normalized in _AMBIGUOUS_CREDENTIAL_KEYS:
                    raise ValueError(f"Credential-bearing JSON field is forbidden: {key}")
                if reject_secret_keys and (
                    normalized in _SECRET_KEYS or normalized.endswith(_SECRET_KEY_SUFFIXES)
                ):
                    raise ValueError(f"Credential-bearing JSON field is forbidden: {key}")
                pending.append((item, depth + 1))
        else:
            raise ValueError(f"Unsupported JSON value: {type(current).__name__}")


def _ecmascript_number(value: float) -> str:
    """Format a finite double using ECMAScript's JSON number conventions."""
    if not math.isfinite(value):
        raise ValueError("JSON numbers must be finite")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    text = repr(abs(value)).lower()
    mantissa, separator, exponent_text = text.partition("e")
    exponent = int(exponent_text) if separator else 0
    before, _, after = mantissa.partition(".")
    digits = before + after
    decimal_position = len(before) + exponent
    leading_zeroes = len(digits) - len(digits.lstrip("0"))
    digits = digits[leading_zeroes:].rstrip("0")
    decimal_position -= leading_zeroes
    digit_count = len(digits)

    if 0 < decimal_position <= 21:
        if digit_count <= decimal_position:
            body = digits + "0" * (decimal_position - digit_count)
        else:
            body = digits[:decimal_position] + "." + digits[decimal_position:]
    elif -6 < decimal_position <= 0:
        body = "0." + "0" * (-decimal_position) + digits
    else:
        scientific_exponent = decimal_position - 1
        body = digits[0]
        if digit_count > 1:
            body += "." + digits[1:]
        body += "e" + ("+" if scientific_exponent >= 0 else "-") + str(abs(scientific_exponent))
    return sign + body


def _canonical_json_text(value: JsonValue) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > JSON_SAFE_INT_MAX:
            raise ValueError("Large JSON integers must use an explicit decimal-string field")
        return str(value)
    if isinstance(value, float):
        return _ecmascript_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(_canonical_json_text(item) for item in value) + "]"
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("JSON object keys must be strings")
        properties = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return (
            "{"
            + ",".join(
                json.dumps(key, ensure_ascii=False) + ":" + _canonical_json_text(value[key])
                for key in properties
            )
            + "}"
        )
    raise ValueError(f"Unsupported JSON value: {type(value).__name__}")


def canonical_json_bytes(value: JsonValue) -> bytes:
    """Serialize I-JSON with RFC 8785 number, string, and property ordering rules."""
    try:
        return _canonical_json_text(value).encode("utf-8")
    except UnicodeError as error:
        raise ValueError("JSON strings must contain valid Unicode, not lone surrogates") from error


class Money(ContractModel):
    amount_minor: Int64String
    currency: CurrencyCode


class VersionedPayload(ContractModel):
    version: int = Field(gt=0, le=JSON_SAFE_INT_MAX)
    data: JsonObject

    @field_validator("version")
    @classmethod
    def positive_version(cls, value: int) -> int:
        if value < 1:
            raise ValueError("Payload version must be positive")
        return value

    @field_validator("data")
    @classmethod
    def bounded_data(cls, value: JsonObject) -> JsonObject:
        validate_safe_json(value)
        return value


def sanitized_json(value: Any) -> JsonValue:
    validate_safe_json(value)
    return value
