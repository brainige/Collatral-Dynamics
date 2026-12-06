from __future__ import annotations

from enum import StrEnum

from pydantic import Field, model_validator

from contracts.models.base import (
    JSON_SAFE_INT_MAX,
    ContentRecord,
    ContractModel,
    ImmutableTuple,
    OpaqueId,
    PrivacyClass,
    Sha256Hex,
    TrustSource,
    UtcDateTime,
)
from contracts.models.checkpoint import sha256_digest
from contracts.models.common import canonical_json_bytes


class ExportMode(StrEnum):
    SAFE = "SAFE"
    COMPLETE_PRIVATE = "COMPLETE_PRIVATE"


class MatureContentFilter(StrEnum):
    EXCLUDE = "EXCLUDE"
    INCLUDE_WITH_ACKNOWLEDGEMENT = "INCLUDE_WITH_ACKNOWLEDGEMENT"


class ExportArtifact(ContractModel):
    artifact_id: OpaqueId
    content_digest: Sha256Hex
    schema_version: int = Field(ge=1, le=JSON_SAFE_INT_MAX)
    privacy_class: PrivacyClass = Field(strict=False)
    trust_source: TrustSource = Field(strict=False)
    reviewed_import_projection: bool = False


class ExportApproval(ContractModel):
    """Trusted user approval bound to the complete manifest being published."""

    approval_id: OpaqueId
    export_id: OpaqueId
    world_id: OpaqueId
    run_id: OpaqueId
    mode: ExportMode = Field(strict=False)
    manifest_revision: int = Field(ge=0, le=JSON_SAFE_INT_MAX)
    manifest_digest: Sha256Hex


def export_manifest_digest(manifest: ExportManifest) -> str:
    return sha256_digest(canonical_json_bytes(manifest.model_dump(mode="json")))


class ExportManifest(ContentRecord):
    export_id: OpaqueId
    world_id: OpaqueId
    run_id: OpaqueId
    created_at: UtcDateTime
    format_version: int = Field(ge=1, le=JSON_SAFE_INT_MAX)
    mode: ExportMode = Field(strict=False)
    included_artifacts: ImmutableTuple[ExportArtifact]
    contains_private_data: bool
    contains_model_cache: bool
    mature_content_filter: MatureContentFilter = Field(strict=False)
    mature_content_acknowledgement_id: OpaqueId | None = None
    complete_private_approval_id: OpaqueId | None = None

    @model_validator(mode="after")
    def approved_export_boundaries(self):
        artifact_ids = [artifact.artifact_id for artifact in self.included_artifacts]
        if len(artifact_ids) != len(set(artifact_ids)):
            raise ValueError("Export artifact IDs must be unique")
        has_private = any(
            artifact.privacy_class != PrivacyClass.STANDARD for artifact in self.included_artifacts
        )
        if self.contains_private_data != has_private:
            raise ValueError("containsPrivateData must match the included artifacts")
        if self.mode == ExportMode.SAFE:
            if has_private:
                raise ValueError("SAFE exports cannot contain private material")
            if any(
                artifact.trust_source == TrustSource.IMPORT
                and not artifact.reviewed_import_projection
                for artifact in self.included_artifacts
            ):
                raise ValueError("SAFE exports need a reviewed import projection")
            if self.complete_private_approval_id is not None:
                raise ValueError("SAFE exports cannot carry a complete-private approval")
        elif self.complete_private_approval_id is None:
            raise ValueError("COMPLETE_PRIVATE exports require explicit approval")
        if (
            self.mature_content_filter == MatureContentFilter.INCLUDE_WITH_ACKNOWLEDGEMENT
            and self.mature_content_acknowledgement_id is None
        ):
            raise ValueError("Mature-content inclusion needs an acknowledgement")
        if (
            self.mature_content_filter == MatureContentFilter.EXCLUDE
            and self.mature_content_acknowledgement_id is not None
        ):
            raise ValueError("Excluded mature content does not need an acknowledgement")
        return self


def _assert_approval_binding(
    manifest: ExportManifest,
    approval: ExportApproval | None,
    expected_id: str | None,
    label: str,
) -> None:
    if (
        expected_id is None
        or approval is None
        or approval.approval_id != expected_id
        or approval.export_id != manifest.export_id
        or approval.world_id != manifest.world_id
        or approval.run_id != manifest.run_id
        or approval.mode != manifest.mode
        or approval.manifest_revision != manifest.revision
        or approval.manifest_digest != export_manifest_digest(manifest)
    ):
        raise ValueError(f"{label} approval is not bound to this exact export manifest")


def assert_export_authority(
    manifest: ExportManifest,
    *,
    source_privacy: dict[str, PrivacyClass | str],
    source_trust: dict[str, TrustSource | str],
    expected_artifact_digests: dict[str, str],
    expected_schema_versions: dict[str, int],
    artifact_bytes: dict[str, bytes],
    reviewed_import_artifact_ids: set[str],
    private_export_approvals: dict[str, ExportApproval],
    mature_content_acknowledgements: dict[str, ExportApproval],
    model_cache_artifact_ids: set[str],
) -> None:
    """Check the trusted approval and source records behind an export manifest."""
    included_ids = [artifact.artifact_id for artifact in manifest.included_artifacts]
    if len(included_ids) != len(set(included_ids)) or set(included_ids) != set(artifact_bytes):
        raise ValueError("Export artifact set must be unique and match the actual bytes")
    if manifest.mode == ExportMode.COMPLETE_PRIVATE:
        _assert_approval_binding(
            manifest,
            private_export_approvals.get(manifest.export_id),
            manifest.complete_private_approval_id,
            "COMPLETE_PRIVATE",
        )
    if manifest.mature_content_filter == MatureContentFilter.INCLUDE_WITH_ACKNOWLEDGEMENT:
        _assert_approval_binding(
            manifest,
            mature_content_acknowledgements.get(manifest.export_id),
            manifest.mature_content_acknowledgement_id,
            "Mature-content acknowledgement",
        )

    authoritative_privacy = []
    for artifact in manifest.included_artifacts:
        artifact_id = artifact.artifact_id
        if artifact_id not in source_privacy:
            raise ValueError(f"Artifact has missing privacy metadata: {artifact_id}")
        if artifact_id not in source_trust:
            raise ValueError(f"Artifact has missing trust metadata: {artifact_id}")
        privacy = PrivacyClass(source_privacy[artifact_id])
        trust = TrustSource(source_trust[artifact_id])
        if artifact.privacy_class != privacy:
            raise ValueError("Artifact privacy metadata does not match its source record")
        if artifact.trust_source != trust:
            raise ValueError("Artifact trust metadata does not match its source record")

        expected_digest = expected_artifact_digests.get(artifact_id)
        content = artifact_bytes.get(artifact_id)
        actual_digest = None if content is None else sha256_digest(content)
        if (
            expected_digest is None
            or artifact.content_digest != expected_digest
            or actual_digest != expected_digest
        ):
            raise ValueError("Artifact content digest does not match authoritative bytes")
        if expected_schema_versions.get(artifact_id) != artifact.schema_version:
            raise ValueError("Artifact schema version does not match its source record")
        if artifact.reviewed_import_projection != (artifact_id in reviewed_import_artifact_ids):
            raise ValueError("Artifact import review state does not match its source record")
        authoritative_privacy.append(privacy)

    contains_private = any(value != PrivacyClass.STANDARD for value in authoritative_privacy)
    if manifest.contains_private_data != contains_private:
        raise ValueError("Export privacy flag does not match authoritative artifact metadata")
    contains_model_cache = any(
        artifact.artifact_id in model_cache_artifact_ids for artifact in manifest.included_artifacts
    )
    if manifest.contains_model_cache != contains_model_cache:
        raise ValueError("Export model cache flag does not match authoritative artifact metadata")
