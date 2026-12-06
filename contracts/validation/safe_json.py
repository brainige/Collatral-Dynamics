"""JSON Schema counterparts for the bounded JSON boundary in models.common."""

from contracts.models import common as model_common

_DEPTH_LIMIT = 32


def _case_insensitive(text: str) -> str:
    return "".join(f"[{char.lower()}{char.upper()}]" if char.isalpha() else char for char in text)


def _normalized_key_pattern(name: str, *, suffix: bool = False) -> str:
    separator = "[^A-Za-z0-9]*"
    body = separator.join(_case_insensitive(char) for char in name)
    return "^" + (r"[\s\S]*" if suffix else separator) + body + separator + "$"


def _property_name_schema(*, provider: bool) -> dict[str, object]:
    exact = set(model_common._SECRET_KEYS)
    suffixes = set(model_common._SECRET_KEY_SUFFIXES)
    if provider:
        exact.update(model_common._PROVIDER_HEADER_KEYS)
        exact.update(model_common._AMBIGUOUS_CREDENTIAL_KEYS)
    patterns = [_normalized_key_pattern(name) for name in sorted(exact)]
    patterns.extend(_normalized_key_pattern(name, suffix=True) for name in sorted(suffixes))
    return {"not": {"anyOf": [{"pattern": pattern} for pattern in patterns]}}


def _credential_text_patterns(*, provider: bool) -> list[str]:
    words = [
        _case_insensitive("api") + "[_ -]?" + _case_insensitive("key"),
        _case_insensitive("access") + "[_ -]?" + _case_insensitive("token"),
        _case_insensitive("refresh") + "[_ -]?" + _case_insensitive("token"),
        _case_insensitive("session")
        + "[_ -]?(?:"
        + _case_insensitive("token")
        + "|"
        + _case_insensitive("key")
        + ")",
        _case_insensitive("authorization"),
        _case_insensitive("password"),
        _case_insensitive("secret"),
        _case_insensitive("secret") + "[_ -]?" + _case_insensitive("key"),
        _case_insensitive("client")
        + "[_ -]?"
        + _case_insensitive("secret")
        + "(?:[_ -]?"
        + _case_insensitive("key")
        + ")?",
        _case_insensitive("token"),
        _case_insensitive("credential") + "(?:s)?",
        _case_insensitive("cookie"),
        _case_insensitive("private") + "[_ -]?" + _case_insensitive("key"),
        _case_insensitive("set") + "[_ -]?" + _case_insensitive("cookie"),
    ]
    patterns = [r"\b(?:" + "|".join(words) + r")\b\s*[:=]\s*\S+"]
    patterns.append(r"\b" + _case_insensitive("bearer") + r"\s+[A-Za-z0-9._~+/=-]{8,}")
    patterns.append(
        "-----" + _case_insensitive("begin") + "[^-]+" + _case_insensitive("private key") + "-----"
    )
    if provider:
        patterns.append(
            r"\b(?:"
            + _case_insensitive("key")
            + "|"
            + _case_insensitive("auth")
            + r")\b\s*[:=]\s*\S+"
        )
    return patterns


def _string_schema(*, provider: bool) -> dict[str, object]:
    return {
        "type": "string",
        "maxLength": 100_000,
        "not": {
            "anyOf": [
                {"pattern": pattern} for pattern in _credential_text_patterns(provider=provider)
            ]
        },
    }


def _number_schema() -> dict[str, object]:
    return {
        "anyOf": [
            {
                "type": "number",
                "minimum": -model_common.JSON_SAFE_INT_MAX,
                "maximum": model_common.JSON_SAFE_INT_MAX,
            },
            {"type": "number", "not": {"multipleOf": 1}},
        ]
    }


def _object_schema(prefix: str, depth: int, *, provider: bool) -> dict[str, object]:
    schema: dict[str, object] = {
        "type": "object",
        "maxProperties": 1_000,
        "propertyNames": _property_name_schema(provider=provider),
    }
    if depth == _DEPTH_LIMIT:
        schema["maxProperties"] = 0
    else:
        schema["additionalProperties"] = {"$ref": f"#/$defs/{prefix}{depth + 1}"}
    return schema


def _value_schema(prefix: str, depth: int, *, provider: bool) -> dict[str, object]:
    array: dict[str, object] = {"type": "array", "maxItems": 10_000}
    if depth == _DEPTH_LIMIT:
        array["maxItems"] = 0
    else:
        array["items"] = {"$ref": f"#/$defs/{prefix}{depth + 1}"}
    return {
        "anyOf": [
            {"type": "null"},
            {"type": "boolean"},
            _number_schema(),
            _string_schema(provider=provider),
            array,
            _object_schema(prefix, depth, provider=provider),
        ]
    }


def safe_json_schema_definitions() -> dict[str, object]:
    """Return finite-depth schemas; total node count remains a semantic check."""
    definitions: dict[str, object] = {}
    for prefix, provider in [("SafeJsonValue", False), ("ProviderJsonValue", True)]:
        for depth in range(_DEPTH_LIMIT + 1):
            definitions[f"{prefix}{depth}"] = _value_schema(prefix, depth, provider=provider)
    definitions["SafeJsonObject"] = _object_schema("SafeJsonValue", 0, provider=False)
    definitions["ProviderJsonObject"] = _object_schema("ProviderJsonValue", 0, provider=True)
    definitions["SafeChatContent"] = {
        **_string_schema(provider=True),
        "minLength": 1,
    }
    return definitions
