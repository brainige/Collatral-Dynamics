import ipaddress
from enum import StrEnum
from typing import Annotated, Literal
from urllib.parse import unquote, urlsplit

from pydantic import AnyUrl, Field, JsonValue, StringConstraints, field_validator, model_validator

from contracts.models.base import (
    JSON_SAFE_INT_MAX,
    ContentRecord,
    ContractModel,
    ImmutableTuple,
    MachineCode,
    NonEmptyText,
    OpaqueId,
    SemVer,
    UtcDateTime,
    VersionedRecord,
)
from contracts.models.common import (
    ProviderJsonObject,
    ProviderJsonValue,
    SafeChatContent,
    validate_safe_json,
)

type SlotId = Annotated[int, Field(ge=1, le=5)]
type EnvironmentName = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,127}$")]
type ProviderName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]


def _safe_model_text(value: str) -> str:
    validate_safe_json(value, reject_ambiguous_credentials=True)
    return value


class LlmSlotConfig(VersionedRecord):
    slot_id: SlotId
    base_url: AnyUrl = Field(strict=False)
    model: NonEmptyText
    rpm: int = Field(gt=0, le=100_000)
    enabled: bool
    key_env_var: EnvironmentName
    max_requests_per_run: int | None = Field(default=None, gt=0, le=JSON_SAFE_INT_MAX)
    max_tokens_per_run: int | None = Field(default=None, gt=0, le=JSON_SAFE_INT_MAX)
    timeout_ms: int | None = Field(default=None, gt=0, le=300_000)
    max_concurrency: int | None = Field(default=None, gt=0, le=100)

    @field_validator("model")
    @classmethod
    def safe_model_metadata(cls, value: str) -> str:
        return _safe_model_text(value)

    @field_validator("base_url", mode="before")
    @classmethod
    def canonical_http_loopback(cls, value):
        if isinstance(value, str) and value.lower().startswith("http://"):
            host = urlsplit(value).hostname
            try:
                address = ipaddress.ip_address(host) if host is not None else None
                loopback = (
                    address is not None and address.is_loopback and host == address.compressed
                )
            except ValueError:
                loopback = False
            if not loopback:
                raise ValueError("HTTP is permitted only for a canonical numeric loopback provider")
        return value

    @model_validator(mode="after")
    def safe_provider_root(self):
        if self.base_url.username is not None or self.base_url.password is not None:
            raise ValueError("Provider URLs cannot contain credentials")
        if self.base_url.query is not None or self.base_url.fragment is not None:
            raise ValueError("Provider base URLs cannot contain queries or fragments")
        if self.base_url.path and "%" in self.base_url.path:
            raise ValueError("Provider base URL paths cannot contain percent-encoded material")
        validate_safe_json(
            unquote(str(self.base_url)),
            reject_ambiguous_credentials=True,
        )
        if self.base_url.scheme == "https":
            return self
        if self.base_url.scheme != "http":
            raise ValueError("Provider URLs must use HTTPS or the numeric loopback HTTP profile")
        host = self.base_url.host
        if host is None:
            raise ValueError("Provider URL must include a host")
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError as error:
            raise ValueError("HTTP is permitted only for a numeric loopback provider") from error
        if not loopback:
            raise ValueError("HTTP is permitted only for a numeric loopback provider")
        return self


class MessageRole(StrEnum):
    SYSTEM = "SYSTEM"
    USER = "USER"
    ASSISTANT = "ASSISTANT"
    TOOL = "TOOL"


class ChatMessage(ContractModel):
    role: MessageRole = Field(strict=False)
    content: SafeChatContent

    @field_validator("content")
    @classmethod
    def no_credentials(cls, value: str) -> str:
        validate_safe_json(value, reject_ambiguous_credentials=True)
        return value


class MachineValidationError(ContractModel):
    code: MachineCode
    path: str = Field(max_length=1000, pattern=r"^[A-Za-z0-9_.\[\]-]{0,1000}$")
    message: Literal["The value failed contract validation."]


class TokenUsage(ContractModel):
    prompt_tokens: int = Field(ge=0, le=JSON_SAFE_INT_MAX)
    completion_tokens: int = Field(ge=0, le=JSON_SAFE_INT_MAX)
    total_tokens: int = Field(ge=0, le=JSON_SAFE_INT_MAX)

    @model_validator(mode="after")
    def consistent_total(self):
        if self.total_tokens != self.prompt_tokens + self.completion_tokens:
            raise ValueError("totalTokens must equal promptTokens plus completionTokens")
        return self


class LlmCallStatus(StrEnum):
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    RETRIED = "RETRIED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"


class LlmCallRecord(ContentRecord):
    call_id: OpaqueId
    run_id: OpaqueId
    idempotency_key: OpaqueId
    parent_call_id: OpaqueId | None = None
    attempt: int = Field(ge=0, le=JSON_SAFE_INT_MAX)
    slot_id: SlotId
    provider: ProviderName
    model: NonEmptyText
    request_messages: ImmutableTuple[ChatMessage]
    parameters: ProviderJsonObject
    raw_response: ProviderJsonValue | None = None
    parsed_response: ProviderJsonValue | None = None
    provider_error_class: MachineCode | None = None
    validation_errors: ImmutableTuple[MachineValidationError]
    started_at: UtcDateTime
    completed_at: UtcDateTime | None = None
    duration_ms: int | None = Field(default=None, ge=0, le=JSON_SAFE_INT_MAX)
    harness_version: SemVer
    application_version: SemVer
    usage: TokenUsage | None = None
    status: LlmCallStatus = Field(strict=False)

    @field_validator("model")
    @classmethod
    def safe_model_metadata(cls, value: str) -> str:
        return _safe_model_text(value)

    @field_validator("parameters", "raw_response", "parsed_response")
    @classmethod
    def bounded_json(cls, value: JsonValue | None) -> JsonValue | None:
        if value is not None:
            validate_safe_json(
                value,
                reject_header_sets=True,
                reject_ambiguous_credentials=True,
            )
        return value

    @model_validator(mode="after")
    def complete_outcome(self):
        if self.completed_at is not None and self.completed_at < self.started_at:
            raise ValueError("completedAt cannot precede startedAt")
        if self.status == LlmCallStatus.ACCEPTED and (
            self.parsed_response is None or self.completed_at is None or self.duration_ms is None
        ):
            raise ValueError("ACCEPTED calls need a parsed response and completion measurements")
        if (
            self.status
            in {
                LlmCallStatus.REJECTED,
                LlmCallStatus.RETRIED,
                LlmCallStatus.FAILED,
                LlmCallStatus.TIMED_OUT,
            }
            and not self.provider_error_class
            and not self.validation_errors
        ):
            raise ValueError("Unsuccessful calls need a sanitised error class or validation errors")
        return self
