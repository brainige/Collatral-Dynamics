from enum import StrEnum
from typing import Literal

from pydantic import Field, model_validator

from contracts.models.base import (
    JSON_SAFE_INT_MAX,
    ContentRecord,
    ContractModel,
    ImmutableTuple,
    MachineCode,
    NonEmptyImmutableTuple,
    NonEmptyText,
    OpaqueId,
    SemVer,
    Sha256Hex,
)
from contracts.models.checkpoint import CheckpointRef, sha256_digest
from contracts.models.common import canonical_json_bytes


class ReplayStatus(StrEnum):
    EXACT_AVAILABLE = "EXACT_AVAILABLE"
    EXACT_UNAVAILABLE = "EXACT_UNAVAILABLE"


class ReplayArtifact(ContractModel):
    artifact_id: OpaqueId
    content_digest: Sha256Hex
    schema_version: int = Field(ge=1, le=JSON_SAFE_INT_MAX)
    kind: NonEmptyText
    present: bool
    hash_matches: bool


class CallAttemptRef(ContractModel):
    call_id: OpaqueId
    attempt: int = Field(ge=0, le=JSON_SAFE_INT_MAX)
    artifact_id: OpaqueId


class SourceEpochMapping(ContractModel):
    source_world_id: OpaqueId
    source_run_id: OpaqueId
    source_branch_id: OpaqueId
    source_world_epoch: int = Field(ge=0, le=JSON_SAFE_INT_MAX)
    target_world_epoch: int = Field(ge=0, le=JSON_SAFE_INT_MAX)


class ReplayMissingItem(ContractModel):
    code: MachineCode
    artifact_id: OpaqueId | None = None


class ReplayManifest(ContentRecord):
    world_id: OpaqueId
    run_id: OpaqueId
    branch_id: OpaqueId
    world_epoch: int = Field(ge=0, le=JSON_SAFE_INT_MAX)
    lineage_digest: Sha256Hex
    status: ReplayStatus = Field(strict=False)
    required_artifacts: NonEmptyImmutableTuple[ReplayArtifact]
    logical_call_attempts: ImmutableTuple[CallAttemptRef]
    engine_seed_artifact_id: OpaqueId
    event_random_context_artifact_ids: ImmutableTuple[OpaqueId]
    terminal_policy_artifact_ids: NonEmptyImmutableTuple[OpaqueId]
    event_head_digest: Sha256Hex
    checkpoint_lineage: NonEmptyImmutableTuple[CheckpointRef]
    source_epoch_mappings: ImmutableTuple[SourceEpochMapping]
    harness_version: SemVer
    module_set_version: SemVer
    application_version: SemVer
    missing_items: ImmutableTuple[ReplayMissingItem]

    @model_validator(mode="after")
    def exact_replay_evidence(self):
        artifact_ids = [artifact.artifact_id for artifact in self.required_artifacts]
        if len(artifact_ids) != len(set(artifact_ids)):
            raise ValueError("Replay artifact IDs must be unique")
        referenced = {
            self.engine_seed_artifact_id,
            *self.event_random_context_artifact_ids,
            *self.terminal_policy_artifact_ids,
            *(attempt.artifact_id for attempt in self.logical_call_attempts),
            *(checkpoint.id for checkpoint in self.checkpoint_lineage),
        }
        if not referenced.issubset(artifact_ids):
            raise ValueError("requiredArtifacts must include every replay dependency reference")
        artifacts_by_id = {artifact.artifact_id: artifact for artifact in self.required_artifacts}
        for checkpoint in self.checkpoint_lineage:
            if artifacts_by_id[checkpoint.id].content_digest != checkpoint.content_digest:
                raise ValueError("Checkpoint artifacts must match the checkpoint content digest")
        attempt_keys = [
            (attempt.call_id, attempt.attempt) for attempt in self.logical_call_attempts
        ]
        if len(attempt_keys) != len(set(attempt_keys)):
            raise ValueError("Logical call attempt references must be unique")
        complete = all(
            artifact.present and artifact.hash_matches for artifact in self.required_artifacts
        )
        if self.status == ReplayStatus.EXACT_AVAILABLE:
            if not complete:
                raise ValueError(
                    "EXACT_AVAILABLE requires every artifact to be present and hash-matched"
                )
            if self.missing_items:
                raise ValueError("EXACT_AVAILABLE cannot contain missing items")
        elif complete and not self.missing_items:
            raise ValueError("EXACT_UNAVAILABLE requires a missing or mismatched dependency")
        return self


class ReplayAccessPolicy(ContractModel):
    network_allowed: Literal[False]
    status: ReplayStatus = Field(strict=False)
    error_code: Literal["REPLAY_INCOMPLETE"] | None = None


def replay_manifest_digest(manifest: ReplayManifest) -> str:
    """Authenticate every ordered semantic dependency binding in the manifest."""
    return sha256_digest(canonical_json_bytes(manifest.model_dump(mode="json")))


def assess_replay(
    manifest: ReplayManifest,
    *,
    expected_artifact_digests: dict[str, str],
    artifact_bytes: dict[str, bytes],
    expected_call_attempts: tuple[tuple[str, int, str], ...],
    expected_versions: dict[str, str],
    expected_artifact_schema_versions: dict[str, int],
    expected_manifest_digest: str,
) -> ReplayAccessPolicy:
    """Verify exact replay only from trusted records and actual artifact bytes."""
    artifacts = {artifact.artifact_id: artifact for artifact in manifest.required_artifacts}
    attempts = tuple(
        (attempt.call_id, attempt.attempt, attempt.artifact_id)
        for attempt in manifest.logical_call_attempts
    )
    versions = {
        "contractVersion": manifest.contract_version,
        "harnessVersion": manifest.harness_version,
        "moduleSetVersion": manifest.module_set_version,
        "applicationVersion": manifest.application_version,
    }
    incomplete = (
        set(artifacts) != set(expected_artifact_digests)
        or attempts != expected_call_attempts
        or versions != expected_versions
        or replay_manifest_digest(manifest) != expected_manifest_digest
    )
    for artifact_id, artifact in artifacts.items():
        expected_digest = expected_artifact_digests.get(artifact_id)
        content = artifact_bytes.get(artifact_id)
        if expected_digest is None or content is None:
            incomplete = True
            continue
        actual_digest = sha256_digest(content)
        if (
            artifact.content_digest != expected_digest
            or actual_digest != expected_digest
            or expected_artifact_schema_versions.get(artifact_id) != artifact.schema_version
            or not artifact.present
            or not artifact.hash_matches
        ):
            incomplete = True
    status = (
        ReplayStatus.EXACT_AVAILABLE
        if manifest.status == ReplayStatus.EXACT_AVAILABLE and not incomplete
        else ReplayStatus.EXACT_UNAVAILABLE
    )
    return ReplayAccessPolicy.model_validate(
        {
            "networkAllowed": False,
            "status": status,
            "errorCode": "REPLAY_INCOMPLETE" if status == ReplayStatus.EXACT_UNAVAILABLE else None,
        }
    )
