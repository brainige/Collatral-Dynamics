"""Evidence variants use Pydantic's documented discriminated-union boundary.

Source: https://docs.pydantic.dev/latest/concepts/unions/#discriminated-unions
"""

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AnyUrl, Field, model_validator

from contracts.models.base import (
    JSON_SAFE_INT_MAX,
    JSON_SAFE_INT_MIN,
    ContentRecord,
    ContractModel,
    ImmutableTuple,
    NonEmptyText,
    OpaqueId,
    PrivacyClass,
    Sha256Hex,
    TrustSource,
    UtcDateTime,
    assert_derived_provenance,
)
from contracts.models.checkpoint import sha256_digest
from contracts.models.common import canonical_json_bytes


class WebSourceEvidence(ContractModel):
    type: Literal["WEB_SOURCE"]
    url: AnyUrl = Field(strict=False)
    content_hash: Sha256Hex
    accessed_at: UtcDateTime
    region: NonEmptyText | None
    title: NonEmptyText | None
    publisher: NonEmptyText | None = None

    @model_validator(mode="after")
    def safe_source_url(self):
        if self.url.scheme != "https":
            raise ValueError("Web evidence requires an HTTPS URL")
        if self.url.username is not None or self.url.password is not None:
            raise ValueError("Web evidence URLs cannot contain credentials")
        return self


class UserInputEvidence(ContractModel):
    type: Literal["USER_INPUT"]
    text: NonEmptyText | None = None
    attachment_id: OpaqueId | None = None
    privacy_class: PrivacyClass = Field(strict=False)

    @model_validator(mode="after")
    def exactly_one_input(self):
        if (self.text is None) == (self.attachment_id is None):
            raise ValueError("User evidence requires exactly one text or attachment reference")
        return self


class EngineEventEvidence(ContractModel):
    type: Literal["ENGINE_EVENT"]
    world_id: OpaqueId
    event_id: OpaqueId


class OpinionScale(ContractModel):
    minimum: int = Field(ge=JSON_SAFE_INT_MIN, le=JSON_SAFE_INT_MAX)
    maximum: int = Field(ge=JSON_SAFE_INT_MIN, le=JSON_SAFE_INT_MAX)

    @model_validator(mode="after")
    def ordered_scale(self):
        if self.minimum >= self.maximum:
            raise ValueError("Opinion scale minimum must be below its maximum")
        return self


class SimulatedOpinionEvidence(ContractModel):
    type: Literal["SIMULATED_OPINION"]
    person_id: OpaqueId
    run_id: OpaqueId
    opinion_scale: OpinionScale
    value: int = Field(ge=JSON_SAFE_INT_MIN, le=JSON_SAFE_INT_MAX)
    conversation_id: OpaqueId | None

    @model_validator(mode="after")
    def value_on_scale(self):
        if not self.opinion_scale.minimum <= self.value <= self.opinion_scale.maximum:
            raise ValueError("Opinion value must be inside its declared scale")
        return self


type EvidenceRef = Annotated[
    WebSourceEvidence | UserInputEvidence | EngineEventEvidence | SimulatedOpinionEvidence,
    Field(discriminator="type"),
]


class WorldPackEvidenceKind(StrEnum):
    PERSON = "PERSON"
    EXPERIENCE = "EXPERIENCE"
    SECRET = "SECRET"  # noqa: S105 - evidence classification, not a credential
    RUMOUR = "RUMOUR"
    TRAIT = "TRAIT"
    ROUTINE = "ROUTINE"


class WorldPackEvidenceRef(ContractModel):
    kind: WorldPackEvidenceKind = Field(strict=False)
    evidence_id: OpaqueId
    owner_person_id: OpaqueId
    source_event_id: OpaqueId


class ClaimStatus(StrEnum):
    PENDING = "PENDING"
    SUPPORTED = "SUPPORTED"
    UNVERIFIED = "UNVERIFIED"
    SIMULATED = "SIMULATED"
    UNKNOWN = "UNKNOWN"


class Claim(ContentRecord):
    claim_id: OpaqueId
    text: NonEmptyText
    evidence_refs: ImmutableTuple[EvidenceRef]
    source_run_ids: ImmutableTuple[OpaqueId]
    status: ClaimStatus = Field(strict=False)
    uncertainty_note: NonEmptyText | None = None

    @model_validator(mode="after")
    def supported_by_the_right_evidence(self):
        if self.status == ClaimStatus.SUPPORTED and not any(
            not isinstance(ref, SimulatedOpinionEvidence) for ref in self.evidence_refs
        ):
            raise ValueError("SUPPORTED claims need non-simulated evidence")
        if self.status == ClaimStatus.SIMULATED and (
            not self.evidence_refs
            or any(not isinstance(ref, SimulatedOpinionEvidence) for ref in self.evidence_refs)
        ):
            raise ValueError("SIMULATED claims need only simulated-opinion evidence")
        if (
            self.status not in {ClaimStatus.SUPPORTED, ClaimStatus.SIMULATED}
            and not self.uncertainty_note
        ):
            raise ValueError("An uncertaintyNote is required when a claim is not certain")
        if len(self.source_run_ids) != len(set(self.source_run_ids)):
            raise ValueError("sourceRunIds must be unique")
        simulated_runs = {
            ref.run_id for ref in self.evidence_refs if isinstance(ref, SimulatedOpinionEvidence)
        }
        if not simulated_runs.issubset(set(self.source_run_ids)):
            raise ValueError("sourceRunIds must include every simulated evidence run")
        if (
            any(
                isinstance(ref, UserInputEvidence) and ref.privacy_class != PrivacyClass.STANDARD
                for ref in self.evidence_refs
            )
            and self.privacy_class != PrivacyClass.PRIVATE_DERIVED
        ):
            raise ValueError("Claims derived from private input must be PRIVATE_DERIVED")
        return self


def evidence_digest(reference: EvidenceRef) -> str:
    return sha256_digest(canonical_json_bytes(reference.model_dump(mode="json")))


def assert_claim_supported(
    claim: Claim,
    *,
    verified_evidence_digests: set[str],
    evidence_privacy: dict[str, PrivacyClass | str],
    evidence_trust: dict[str, TrustSource | str],
) -> None:
    """Resolve evidence privacy/trust for every claim and integrity for support."""
    digests = tuple(evidence_digest(ref) for ref in claim.evidence_refs)
    assert_derived_provenance(
        privacy_class=claim.privacy_class,
        trust_source=claim.trust_source,
        source_privacy=evidence_privacy,
        source_trust=evidence_trust,
        source_ids=digests,
    )
    if claim.status != ClaimStatus.SUPPORTED:
        return
    if not digests or any(digest not in verified_evidence_digests for digest in digests):
        raise ValueError("SUPPORTED claims require verified evidence for every reference")
