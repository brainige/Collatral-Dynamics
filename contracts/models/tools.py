from enum import StrEnum
from typing import Annotated

from pydantic import Field, StringConstraints, model_validator

from contracts.models.base import (
    JSON_SAFE_INT_MAX,
    ContentRecord,
    ContractModel,
    ImmutableTuple,
    MachineCode,
    NonEmptyImmutableTuple,
    NonEmptyText,
    OpaqueId,
    UtcDateTime,
)
from contracts.models.common import VersionedPayload
from contracts.models.evidence import WorldPackEvidenceRef

type ToolName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,99}$")]


class Because(ContractModel):
    person_id: OpaqueId
    reason_text: NonEmptyText
    evidence_refs: NonEmptyImmutableTuple[WorldPackEvidenceRef]
    pressure_evidence_refs: ImmutableTuple[WorldPackEvidenceRef]
    uncertainty: NonEmptyText | None = None

    @model_validator(mode="after")
    def owned_distinct_evidence(self):
        for reference in (*self.evidence_refs, *self.pressure_evidence_refs):
            if reference.owner_person_id != self.person_id:
                raise ValueError("World-pack evidence owner must match the acting person")
        for references in (self.evidence_refs, self.pressure_evidence_refs):
            identities = {(ref.kind, ref.evidence_id, ref.source_event_id) for ref in references}
            if len(identities) != len(references):
                raise ValueError("Duplicate evidence references are not independent evidence")
            source_events = [ref.source_event_id for ref in references]
            if len(set(source_events)) != len(source_events):
                raise ValueError("Evidence aliases of the same source event are not independent")
        return self


class ToolCall(ContentRecord):
    tool_call_id: OpaqueId
    run_id: OpaqueId
    correlation_id: OpaqueId
    parent_call_id: OpaqueId | None = None
    tool_name: ToolName
    person_id: OpaqueId
    arguments: VersionedPayload
    expected_world_revision: int = Field(ge=0, le=JSON_SAFE_INT_MAX)
    idempotency_key: OpaqueId
    because: Because | None = None
    correction_attempt: int = Field(ge=0, le=1)
    requested_at: UtcDateTime

    @model_validator(mode="after")
    def reason_belongs_to_actor(self):
        if self.because is not None and self.because.person_id != self.person_id:
            raise ValueError("Because must belong to the acting person")
        return self


class ToolResultStatus(StrEnum):
    APPLIED = "APPLIED"
    REJECTED = "REJECTED"
    CORRECTION_REQUIRED = "CORRECTION_REQUIRED"
    FAILED = "FAILED"


class ToolResult(ContentRecord):
    tool_call_id: OpaqueId
    correlation_id: OpaqueId
    status: ToolResultStatus = Field(strict=False)
    resulting_event_ids: ImmutableTuple[OpaqueId]
    error_code: MachineCode | None = None
    failed_invariant: NonEmptyText | None = None
    completed_at: UtcDateTime

    @model_validator(mode="after")
    def outcome_has_required_evidence(self):
        if self.status == ToolResultStatus.APPLIED:
            if not self.resulting_event_ids:
                raise ValueError("APPLIED results need resultingEventIds")
            if self.error_code is not None or self.failed_invariant is not None:
                raise ValueError("APPLIED results cannot contain failure details")
        else:
            if self.error_code is None or self.failed_invariant is None:
                raise ValueError("Non-applied results need an errorCode and failedInvariant")
            if self.resulting_event_ids:
                raise ValueError("Non-applied results cannot contain resultingEventIds")
        return self


def assert_tool_call_requirements(
    call: ToolCall,
    *,
    life_changing: bool,
    heavy: bool,
    pressure_assessment_valid: bool,
) -> None:
    if life_changing and call.because is None:
        raise ValueError("Because is required for a life-changing tool call")
    if heavy:
        pressure_references = () if call.because is None else call.because.pressure_evidence_refs
        if len(pressure_references) < 2:
            raise ValueError("Heavy actions need at least two independent pressure references")
        if not pressure_assessment_valid:
            raise ValueError("Real pressure assessment is required for a heavy action")


def assert_tool_call_fresh(call: ToolCall, *, current_world_revision: int) -> None:
    if call.expected_world_revision != current_world_revision:
        raise ValueError("REVISION_CONFLICT")


def _idempotency_payload(call: ToolCall) -> dict[str, object]:
    return {
        "runId": call.run_id,
        "personId": call.person_id,
        "toolName": call.tool_name,
        "arguments": call.arguments.model_dump(mode="json"),
        "because": call.because.model_dump(mode="json") if call.because else None,
        "correctionAttempt": call.correction_attempt,
    }


def assert_tool_call_idempotent(previous_call: ToolCall, candidate_call: ToolCall) -> None:
    if previous_call.run_id != candidate_call.run_id:
        return
    if previous_call.idempotency_key != candidate_call.idempotency_key:
        return
    if _idempotency_payload(previous_call) != _idempotency_payload(candidate_call):
        raise ValueError("IDEMPOTENCY_PAYLOAD_MISMATCH")


def assert_correction_allowed(call: ToolCall, *, prior_rejected_attempt: int) -> None:
    if prior_rejected_attempt >= 1 and call.correction_attempt >= 1:
        raise ValueError("CORRECTION_LIMIT_REACHED")
    if call.correction_attempt != prior_rejected_attempt and call.correction_attempt != (
        prior_rejected_attempt + 1
    ):
        raise ValueError("CORRECTION_SEQUENCE_INVALID")
