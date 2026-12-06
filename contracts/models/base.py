"""Shared boundary types and strict model configuration.

Pydantic's official alias, strict-mode, and serialization guides define the
configuration used here: https://docs.pydantic.dev/latest/concepts/alias/,
https://docs.pydantic.dev/latest/concepts/strict_mode/, and
https://docs.pydantic.dev/latest/concepts/serialization/.
"""

import re
from collections.abc import Iterable
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    StringConstraints,
    WithJsonSchema,
    field_validator,
)
from pydantic.alias_generators import to_camel

from contracts._version import SUPPORTED_CONTRACT_MAJOR

INT64_MIN = -(2**63)
INT64_MAX = 2**63 - 1
JSON_SAFE_INT_MAX = 2**53 - 1
JSON_SAFE_INT_MIN = -JSON_SAFE_INT_MAX
_SEMVER_PRERELEASE_ID = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_SEMVER_REMAINDER = (
    r"\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    rf"(?:-{_SEMVER_PRERELEASE_ID}(?:\.{_SEMVER_PRERELEASE_ID})*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
SEMVER_PATTERN = rf"^(0|[1-9][0-9]*){_SEMVER_REMAINDER}$"
SUPPORTED_CONTRACT_VERSION_PATTERN = rf"^{SUPPORTED_CONTRACT_MAJOR}{_SEMVER_REMAINDER}$"
UTC_PATTERN = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$"
OPAQUE_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


def _decimal_string_pattern(limit: int, *, include_zero: bool = True) -> str:
    """Build an exact JSON Schema pattern for canonical decimals up to limit."""
    digits = str(limit)
    short = r"(?:0|[1-9][0-9]{0,17})" if include_zero else r"(?:[1-9][0-9]{0,17})"
    alternatives = [short]
    for index, digit_text in enumerate(digits):
        digit = int(digit_text)
        lower = 1 if index == 0 else 0
        if digit > lower:
            prefix = digits[:index]
            remaining = len(digits) - index - 1
            alternatives.append(f"{prefix}[{lower}-{digit - 1}][0-9]{{{remaining}}}")
    alternatives.append(digits)
    return "(?:" + "|".join(alternatives) + ")"


_INT64_POSITIVE_PATTERN = _decimal_string_pattern(INT64_MAX)
_INT64_NEGATIVE_PATTERN = _decimal_string_pattern(-INT64_MIN, include_zero=False)
INT64_PATTERN = rf"^(?:{_INT64_POSITIVE_PATTERN}|-{_INT64_NEGATIVE_PATTERN})$"


def _parse_int64(value: object) -> int:
    if not isinstance(value, str) or re.fullmatch(INT64_PATTERN, value) is None:
        raise ValueError("Expected a canonical signed int64 decimal string")
    parsed = int(value)
    if not INT64_MIN <= parsed <= INT64_MAX:
        raise ValueError("Integer is outside the signed int64 range")
    return parsed


def _serialize_int64(value: int) -> str:
    return str(value)


Int64String = Annotated[
    int,
    BeforeValidator(_parse_int64),
    PlainSerializer(_serialize_int64, return_type=str),
    WithJsonSchema({"type": "string", "pattern": INT64_PATTERN, "format": "int64"}),
]


def _parse_utc_datetime(value: object) -> datetime:
    if isinstance(value, str):
        if not re.fullmatch(UTC_PATTERN, value):
            raise ValueError("Expected an RFC3339 UTC timestamp ending in Z")
        value = datetime.fromisoformat(value[:-1] + "+00:00")
    if not isinstance(value, datetime):
        raise ValueError("Expected an RFC3339 UTC timestamp")
    offset = value.utcoffset()
    if offset is None or offset != timedelta(0):
        raise ValueError("Timestamp must be UTC")
    return value


def _serialize_utc_datetime(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


UtcDateTime = Annotated[
    datetime,
    BeforeValidator(_parse_utc_datetime),
    PlainSerializer(_serialize_utc_datetime, return_type=str),
    WithJsonSchema({"type": "string", "format": "date-time", "pattern": UTC_PATTERN}),
]


def _validate_opaque_id(value: str) -> str:
    try:
        parsed = UUID(value)
    except ValueError as error:
        raise ValueError("Expected an opaque UUID") from error
    if parsed.int == 0 or str(parsed) != value:
        raise ValueError("Opaque IDs must use canonical non-nil UUID form")
    return value


OpaqueId = Annotated[
    str,
    AfterValidator(_validate_opaque_id),
    WithJsonSchema(
        {
            "type": "string",
            "format": "uuid",
            "pattern": OPAQUE_ID_PATTERN,
            "not": {"const": "00000000-0000-0000-0000-000000000000"},
        }
    ),
]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
SemVer = Annotated[str, StringConstraints(pattern=SEMVER_PATTERN)]
SupportedContractSemVer = Annotated[
    str,
    StringConstraints(pattern=SEMVER_PATTERN),
    WithJsonSchema({"type": "string", "pattern": SUPPORTED_CONTRACT_VERSION_PATTERN}),
]
MachineCode = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,99}$")]
NonEmptyText = Annotated[str, StringConstraints(min_length=1, max_length=100_000)]
SemanticStreamId = Annotated[
    str,
    StringConstraints(
        min_length=1,
        max_length=512,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._~:/@+-]{0,511}$",
    ),
]


def _immutable_array(value: object) -> tuple[object, ...]:
    if isinstance(value, list | tuple):
        return tuple(value)
    raise ValueError("Expected a JSON array")


type ImmutableTuple[T] = Annotated[tuple[T, ...], BeforeValidator(_immutable_array)]
type NonEmptyImmutableTuple[T] = Annotated[
    tuple[T, ...], Field(min_length=1), BeforeValidator(_immutable_array)
]


class PrivacyClass(StrEnum):
    STANDARD = "STANDARD"
    PRIVATE_SOURCE = "PRIVATE_SOURCE"
    PRIVATE_DERIVED = "PRIVATE_DERIVED"


class TrustSource(StrEnum):
    USER = "USER"
    MODEL = "MODEL"
    WEB = "WEB"
    ENGINE = "ENGINE"
    IMPORT = "IMPORT"


class ContractModel(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        extra="forbid",
        frozen=True,
        serialize_by_alias=True,
        strict=True,
        validate_by_alias=True,
        validate_by_name=False,
    )


class VersionedModel(ContractModel):
    schema_version: int = Field(ge=1, le=1)
    contract_version: SupportedContractSemVer

    @field_validator("contract_version")
    @classmethod
    def supported_contract_major(cls, value: str) -> str:
        major = int(value.split(".", 1)[0])
        if major != SUPPORTED_CONTRACT_MAJOR:
            raise ValueError(f"Unsupported contract major version: {major}")
        return value


class VersionedRecord(VersionedModel):
    id: OpaqueId
    revision: int = Field(ge=0, le=JSON_SAFE_INT_MAX)


class ContentRecord(VersionedRecord):
    privacy_class: PrivacyClass = Field(strict=False)
    trust_source: TrustSource = Field(strict=False)


def assert_derived_provenance(
    *,
    privacy_class: PrivacyClass,
    trust_source: TrustSource,
    source_privacy: dict[str, PrivacyClass | str],
    source_trust: dict[str, TrustSource | str],
    source_ids: Iterable[str],
) -> None:
    """Require resolved source metadata and preserve privacy and untrusted provenance."""
    ids = tuple(source_ids)
    if any(source_id not in source_privacy for source_id in ids):
        raise ValueError("Derived content has missing source privacy metadata")
    if any(source_id not in source_trust for source_id in ids):
        raise ValueError("Derived content has missing source trust metadata")
    privacies = [PrivacyClass(source_privacy[source_id]) for source_id in ids]
    expected_privacy = (
        PrivacyClass.PRIVATE_DERIVED
        if any(value != PrivacyClass.STANDARD for value in privacies)
        else PrivacyClass.STANDARD
    )
    if privacy_class != expected_privacy:
        raise ValueError("Derived content from private sources must be PRIVATE_DERIVED")
    trusts = [TrustSource(source_trust[source_id]) for source_id in ids]
    if trust_source == TrustSource.ENGINE and any(
        value in {TrustSource.USER, TrustSource.MODEL, TrustSource.WEB, TrustSource.IMPORT}
        for value in trusts
    ):
        raise ValueError("Untrusted source content cannot become ENGINE trust")
