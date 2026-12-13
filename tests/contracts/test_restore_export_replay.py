import hashlib
from copy import deepcopy

import pytest
from factories import checkpoint_payload, export_payload, replay_payload, restore_payload, uid
from pydantic import ValidationError

from contracts.models import (
    CheckpointRef,
    ExportApproval,
    ExportManifest,
    ReplayManifest,
    RestoreCommand,
    RestorePlan,
    assert_export_authority,
    assess_replay,
    checkpoint_handle,
    export_manifest_digest,
    plan_restore,
    replay_manifest_digest,
    restore_destination,
)

REPLAY_VERSIONS = {
    "contractVersion": "1.0.0",
    "harnessVersion": "1.0.0",
    "moduleSetVersion": "1.0.0",
    "applicationVersion": "0.1.0",
}


def _schema_versions(payload):
    return {
        artifact["artifactId"]: artifact["schemaVersion"]
        for artifact in payload["requiredArtifacts"]
    }


def _replay_digest(payload):
    return replay_manifest_digest(ReplayManifest.model_validate(payload))


def test_latest_restore_continues_same_world_but_older_targets_create_new_world():
    latest = RestoreCommand.model_validate(restore_payload())
    assert restore_destination(latest) == "SAME_WORLD"
    checkpoint = RestoreCommand.model_validate(
        restore_payload() | {"mode": "CHECKPOINT", "checkpointDigest": "a" * 64}
    )
    assert restore_destination(checkpoint) == "NEW_WORLD"
    branch = RestoreCommand.model_validate(
        restore_payload() | {"mode": "BRANCH", "branchId": uid(12)}
    )
    assert restore_destination(branch) == "NEW_WORLD"
    chat = RestoreCommand.model_validate(restore_payload() | {"mode": "CHAT"})
    with pytest.raises(ValueError, match="CHAT_RULE_UNSETTLED"):
        restore_destination(chat)


def test_restore_target_fields_cannot_be_ambiguous():
    with pytest.raises(ValidationError, match="checkpointDigest"):
        RestoreCommand.model_validate(restore_payload() | {"mode": "CHECKPOINT"})
    with pytest.raises(ValidationError, match="branchId"):
        RestoreCommand.model_validate(restore_payload() | {"mode": "BRANCH"})
    with pytest.raises(ValidationError, match="LATEST"):
        RestoreCommand.model_validate(restore_payload() | {"branchId": uid(12)})


def _pre_restore_checkpoint():
    return CheckpointRef.model_validate(checkpoint_payload() | {"kind": "PRE_RESTORE"})


def test_restore_plan_requires_a_safety_checkpoint_and_preserves_latest_history():
    command = RestoreCommand.model_validate(restore_payload())
    plan = plan_restore(
        command,
        pre_restore_checkpoint=_pre_restore_checkpoint(),
        target_world_id=uid(10),
        target_run_id=uid(11),
        target_branch_id=uid(12),
        source_world_epoch=1,
    )
    assert plan.destination == "SAME_WORLD"
    assert plan.history_preserved is True
    assert plan.live_grants_carried_forward is True
    assert plan.pre_restore_checkpoint.kind == "PRE_RESTORE"


def test_historical_restore_plan_uses_new_ids_and_no_live_grant_inheritance():
    command = RestoreCommand.model_validate(
        restore_payload() | {"mode": "CHECKPOINT", "checkpointDigest": "a" * 64}
    )
    plan = plan_restore(
        command,
        pre_restore_checkpoint=_pre_restore_checkpoint(),
        target_world_id=uid(20),
        target_run_id=uid(21),
        target_branch_id=uid(22),
        source_world_epoch=8,
    )
    assert plan.destination == "NEW_WORLD"
    assert plan.target_world_id == uid(20)
    assert plan.live_grants_carried_forward is False
    with pytest.raises(ValueError, match="new IDs"):
        plan_restore(
            command,
            pre_restore_checkpoint=_pre_restore_checkpoint(),
            target_world_id=uid(10),
            target_run_id=uid(11),
            target_branch_id=uid(22),
            source_world_epoch=8,
        )


def test_restore_plan_rejects_a_missing_safety_checkpoint_or_unsettled_chat_rule():
    command = RestoreCommand.model_validate(restore_payload())
    with pytest.raises(ValueError, match="PRE_RESTORE"):
        plan_restore(
            command,
            pre_restore_checkpoint=CheckpointRef.model_validate(checkpoint_payload()),
            target_world_id=uid(10),
            target_run_id=uid(11),
            target_branch_id=uid(12),
            source_world_epoch=1,
        )
    chat = RestoreCommand.model_validate(restore_payload() | {"mode": "CHAT"})
    with pytest.raises(ValueError, match="CHAT_RULE_UNSETTLED"):
        plan_restore(
            chat,
            pre_restore_checkpoint=_pre_restore_checkpoint(),
            target_world_id=uid(20),
            target_run_id=uid(21),
            target_branch_id=uid(22),
            source_world_epoch=8,
        )


def test_safe_export_allows_standard_artifacts_and_rejects_private_material():
    manifest = ExportManifest.model_validate(export_payload())
    assert manifest.contains_private_data is False
    private = export_payload()
    private["includedArtifacts"][0]["privacyClass"] = "PRIVATE_DERIVED"
    private["containsPrivateData"] = True
    with pytest.raises(ValidationError, match="SAFE"):
        ExportManifest.model_validate(private)


def test_private_export_needs_explicit_approval_and_mature_content_acknowledgement():
    private = export_payload()
    private["includedArtifacts"][0]["privacyClass"] = "PRIVATE_DERIVED"
    private.update(
        {
            "mode": "COMPLETE_PRIVATE",
            "containsPrivateData": True,
            "matureContentFilter": "INCLUDE_WITH_ACKNOWLEDGEMENT",
            "matureContentAcknowledgementId": uid(970),
            "completePrivateApprovalId": uid(971),
        }
    )
    assert ExportManifest.model_validate(private).mode == "COMPLETE_PRIVATE"
    with pytest.raises(ValidationError, match="approval"):
        ExportManifest.model_validate(private | {"completePrivateApprovalId": None})
    with pytest.raises(ValidationError, match="acknowledgement"):
        ExportManifest.model_validate(private | {"matureContentAcknowledgementId": None})


def test_safe_export_rejects_unreviewed_imports_and_false_privacy_flags():
    payload = export_payload()
    payload["includedArtifacts"][0]["trustSource"] = "IMPORT"
    with pytest.raises(ValidationError, match="reviewed import"):
        ExportManifest.model_validate(payload)
    with pytest.raises(ValidationError, match="containsPrivateData"):
        ExportManifest.model_validate(export_payload() | {"containsPrivateData": True})


def _export_with_authority(payload=None):
    payload = deepcopy(payload or export_payload())
    content = b"synthetic export bytes"
    digest = hashlib.sha256(content).hexdigest()
    payload["includedArtifacts"][0]["contentDigest"] = digest
    manifest = ExportManifest.model_validate(payload)
    artifact = payload["includedArtifacts"][0]
    artifact_id = artifact["artifactId"]

    def approval(approval_id):
        return ExportApproval.model_validate(
            {
                "approvalId": approval_id,
                "exportId": manifest.export_id,
                "worldId": manifest.world_id,
                "runId": manifest.run_id,
                "mode": manifest.mode,
                "manifestRevision": manifest.revision,
                "manifestDigest": export_manifest_digest(manifest),
            }
        )

    authority = {
        "source_privacy": {artifact_id: artifact["privacyClass"]},
        "source_trust": {artifact_id: artifact["trustSource"]},
        "expected_artifact_digests": {artifact_id: digest},
        "expected_schema_versions": {artifact_id: artifact["schemaVersion"]},
        "artifact_bytes": {artifact_id: content},
        "reviewed_import_artifact_ids": (
            {artifact_id} if artifact["reviewedImportProjection"] else set()
        ),
        "private_export_approvals": (
            {manifest.export_id: approval(manifest.complete_private_approval_id)}
            if manifest.mode == "COMPLETE_PRIVATE"
            else {}
        ),
        "mature_content_acknowledgements": (
            {manifest.export_id: approval(manifest.mature_content_acknowledgement_id)}
            if manifest.mature_content_filter == "INCLUDE_WITH_ACKNOWLEDGEMENT"
            else {}
        ),
        "model_cache_artifact_ids": set(),
    }
    return manifest, authority


def test_export_flags_are_checked_against_authoritative_artifact_metadata():
    manifest, authority = _export_with_authority()
    assert_export_authority(manifest, **authority)
    with pytest.raises(ValueError, match="privacy"):
        assert_export_authority(
            manifest, **authority | {"source_privacy": {uid(951): "PRIVATE_DERIVED"}}
        )
    with pytest.raises(ValueError, match="model cache"):
        assert_export_authority(manifest, **authority | {"model_cache_artifact_ids": {uid(951)}})
    cached = ExportManifest.model_validate(
        manifest.model_dump(mode="json") | {"containsModelCache": True}
    )
    assert_export_authority(cached, **authority | {"model_cache_artifact_ids": {uid(951)}})
    with pytest.raises(ValueError, match="missing privacy metadata"):
        assert_export_authority(manifest, **authority | {"source_privacy": {}})


def test_export_authority_verifies_approval_bytes_trust_schema_and_import_review():
    private = export_payload()
    private["includedArtifacts"][0].update(
        {"privacyClass": "PRIVATE_DERIVED", "trustSource": "MODEL"}
    )
    private.update(
        {
            "mode": "COMPLETE_PRIVATE",
            "containsPrivateData": True,
            "matureContentFilter": "INCLUDE_WITH_ACKNOWLEDGEMENT",
            "matureContentAcknowledgementId": uid(970),
            "completePrivateApprovalId": uid(971),
        }
    )
    manifest, authority = _export_with_authority(private)
    assert_export_authority(manifest, **authority)
    with pytest.raises(ValueError, match="approval"):
        assert_export_authority(manifest, **authority | {"private_export_approvals": {}})
    with pytest.raises(ValueError, match="digest"):
        assert_export_authority(manifest, **authority | {"artifact_bytes": {uid(951): b"tampered"}})
    with pytest.raises(ValueError, match="trust"):
        assert_export_authority(manifest, **authority | {"source_trust": {uid(951): "ENGINE"}})
    with pytest.raises(ValueError, match="schema"):
        assert_export_authority(manifest, **authority | {"expected_schema_versions": {uid(951): 2}})

    imported = export_payload()
    imported["includedArtifacts"][0].update(
        {"trustSource": "IMPORT", "reviewedImportProjection": True}
    )
    imported_manifest, imported_authority = _export_with_authority(imported)
    assert_export_authority(imported_manifest, **imported_authority)
    with pytest.raises(ValueError, match="review"):
        assert_export_authority(
            imported_manifest, **imported_authority | {"reviewed_import_artifact_ids": set()}
        )


def test_private_export_approval_covers_the_exact_artifact_set():
    private = export_payload()
    private["includedArtifacts"][0].update(
        {"privacyClass": "PRIVATE_DERIVED", "trustSource": "MODEL"}
    )
    private.update(
        {
            "mode": "COMPLETE_PRIVATE",
            "containsPrivateData": True,
            "completePrivateApprovalId": uid(971),
        }
    )
    _, original_authority = _export_with_authority(private)
    changed = deepcopy(private)
    changed["includedArtifacts"][0]["artifactId"] = uid(999)
    changed_manifest, changed_authority = _export_with_authority(changed)
    changed_authority["private_export_approvals"] = original_authority["private_export_approvals"]
    with pytest.raises(ValueError, match="approval"):
        assert_export_authority(changed_manifest, **changed_authority)


def test_exact_available_manifest_has_all_references_and_matching_hashes():
    payload = replay_payload()
    expected, contents, calls = _replay_authority(payload)
    manifest = ReplayManifest.model_validate(payload)
    policy = assess_replay(
        manifest,
        expected_artifact_digests=expected,
        artifact_bytes=contents,
        expected_call_attempts=calls,
        expected_versions=REPLAY_VERSIONS,
        expected_artifact_schema_versions=_schema_versions(payload),
        expected_manifest_digest=_replay_digest(payload),
    )
    assert policy.network_allowed is False
    assert policy.error_code is None


def test_hash_mismatch_makes_replay_incomplete_without_network_fallback():
    payload = replay_payload()
    payload["requiredArtifacts"][1]["hashMatches"] = False
    with pytest.raises(ValidationError, match="EXACT_AVAILABLE"):
        ReplayManifest.model_validate(payload)
    payload["status"] = "EXACT_UNAVAILABLE"
    payload["missingItems"] = [{"code": "ARTIFACT_HASH_MISMATCH", "artifactId": uid(961)}]
    manifest = ReplayManifest.model_validate(payload)
    expected, contents, calls = _replay_authority(payload)
    policy = assess_replay(
        manifest,
        expected_artifact_digests=expected,
        artifact_bytes=contents,
        expected_call_attempts=calls,
        expected_versions=REPLAY_VERSIONS,
        expected_artifact_schema_versions=_schema_versions(payload),
        expected_manifest_digest=_replay_digest(payload),
    )
    assert policy.network_allowed is False
    assert policy.error_code == "REPLAY_INCOMPLETE"


def test_unavailable_manifest_needs_a_reason_and_available_covers_every_reference():
    with pytest.raises(ValidationError, match="EXACT_UNAVAILABLE"):
        ReplayManifest.model_validate(replay_payload() | {"status": "EXACT_UNAVAILABLE"})
    payload = replay_payload()
    del payload["requiredArtifacts"][1]
    payload["status"] = "EXACT_UNAVAILABLE"
    payload["missingItems"] = [{"code": "ARTIFACT_MISSING", "artifactId": uid(961)}]
    with pytest.raises(ValidationError, match="requiredArtifacts"):
        ReplayManifest.model_validate(payload)


def _replay_authority(payload):
    expected_digests = {}
    artifact_bytes = {}
    for artifact in payload["requiredArtifacts"]:
        content = f"synthetic artifact: {artifact['artifactId']}".encode()
        digest = hashlib.sha256(content).hexdigest()
        artifact["contentDigest"] = digest
        expected_digests[artifact["artifactId"]] = digest
        artifact_bytes[artifact["artifactId"]] = content
        if artifact["kind"] == "CHECKPOINT":
            for checkpoint in payload["checkpointLineage"]:
                if checkpoint["id"] == artifact["artifactId"]:
                    checkpoint["contentDigest"] = digest
                    checkpoint["checkpointId"] = checkpoint_handle(digest, 0)
    expected_calls = tuple(
        (call["callId"], call["attempt"], call["artifactId"])
        for call in payload["logicalCallAttempts"]
    )
    return expected_digests, artifact_bytes, expected_calls


def test_replay_verifies_real_artifact_bytes_and_every_required_call():
    payload = replay_payload()
    expected, contents, calls = _replay_authority(payload)
    manifest = ReplayManifest.model_validate(payload)
    policy = assess_replay(
        manifest,
        expected_artifact_digests=expected,
        artifact_bytes=contents,
        expected_call_attempts=calls,
        expected_versions=REPLAY_VERSIONS,
        expected_artifact_schema_versions=_schema_versions(payload),
        expected_manifest_digest=_replay_digest(payload),
    )
    assert policy.status == "EXACT_AVAILABLE"
    assert policy.network_allowed is False
    assert policy.error_code is None


def test_replay_self_attestation_cannot_hide_missing_tampered_or_omitted_records():
    payload = replay_payload()
    expected, contents, calls = _replay_authority(payload)
    manifest = ReplayManifest.model_validate(payload)
    missing = dict(contents)
    del missing[uid(961)]
    for candidate in [
        missing,
        contents | {uid(960): b"tampered synthetic bytes"},
    ]:
        policy = assess_replay(
            manifest,
            expected_artifact_digests=expected,
            artifact_bytes=candidate,
            expected_call_attempts=calls,
            expected_versions=REPLAY_VERSIONS,
            expected_artifact_schema_versions=_schema_versions(payload),
            expected_manifest_digest=_replay_digest(payload),
        )
        assert policy.status == "EXACT_UNAVAILABLE"
        assert policy.error_code == "REPLAY_INCOMPLETE"
        assert policy.network_allowed is False
    omitted = ReplayManifest.model_validate(payload | {"logicalCallAttempts": []})
    policy = assess_replay(
        omitted,
        expected_artifact_digests=expected,
        artifact_bytes=contents,
        expected_call_attempts=calls,
        expected_versions=REPLAY_VERSIONS,
        expected_artifact_schema_versions=_schema_versions(payload),
        expected_manifest_digest=_replay_digest(payload),
    )
    assert policy.status == "EXACT_UNAVAILABLE"
    assert policy.error_code == "REPLAY_INCOMPLETE"


def test_replay_rejects_reordered_or_rebound_call_artifacts():
    payload = replay_payload()
    second_artifact = deepcopy(payload["requiredArtifacts"][3])
    second_artifact["artifactId"] = uid(964)
    payload["requiredArtifacts"].append(second_artifact)
    payload["logicalCallAttempts"].append(
        {"callId": uid(900), "attempt": 1, "artifactId": uid(964)}
    )
    expected, contents, calls = _replay_authority(payload)

    reordered = deepcopy(payload)
    reordered["logicalCallAttempts"].reverse()
    policy = assess_replay(
        ReplayManifest.model_validate(reordered),
        expected_artifact_digests=expected,
        artifact_bytes=contents,
        expected_call_attempts=calls,
        expected_versions=REPLAY_VERSIONS,
        expected_artifact_schema_versions=_schema_versions(payload),
        expected_manifest_digest=_replay_digest(payload),
    )
    assert policy.status == "EXACT_UNAVAILABLE"

    rebound = deepcopy(payload)
    rebound["logicalCallAttempts"][0]["artifactId"] = uid(960)
    policy = assess_replay(
        ReplayManifest.model_validate(rebound),
        expected_artifact_digests=expected,
        artifact_bytes=contents,
        expected_call_attempts=calls,
        expected_versions=REPLAY_VERSIONS,
        expected_artifact_schema_versions=_schema_versions(payload),
        expected_manifest_digest=_replay_digest(payload),
    )
    assert policy.status == "EXACT_UNAVAILABLE"


def test_replay_rejects_a_different_semantic_version_context():
    payload = replay_payload()
    expected, contents, calls = _replay_authority(payload)
    policy = assess_replay(
        ReplayManifest.model_validate(payload),
        expected_artifact_digests=expected,
        artifact_bytes=contents,
        expected_call_attempts=calls,
        expected_versions=REPLAY_VERSIONS | {"harnessVersion": "2.0.0"},
        expected_artifact_schema_versions=_schema_versions(payload),
        expected_manifest_digest=_replay_digest(payload),
    )
    assert policy.status == "EXACT_UNAVAILABLE"
    assert policy.network_allowed is False


@pytest.mark.parametrize(("contract_version", "artifact_schema"), [("1.1.0", 1), ("1.0.0", 2)])
def test_replay_rejects_contract_and_artifact_schema_version_mismatches(
    contract_version, artifact_schema
):
    original = replay_payload()
    expected_schemas = _schema_versions(original)
    payload = deepcopy(original)
    payload["contractVersion"] = contract_version
    payload["requiredArtifacts"][0]["schemaVersion"] = artifact_schema
    expected, contents, calls = _replay_authority(payload)
    policy = assess_replay(
        ReplayManifest.model_validate(payload),
        expected_artifact_digests=expected,
        artifact_bytes=contents,
        expected_call_attempts=calls,
        expected_versions=REPLAY_VERSIONS,
        expected_artifact_schema_versions=expected_schemas,
        expected_manifest_digest=_replay_digest(original),
    )
    assert policy.status == "EXACT_UNAVAILABLE"
    assert policy.error_code == "REPLAY_INCOMPLETE"


@pytest.mark.parametrize("binding", ["engine_seed", "terminal_policy_order"])
def test_replay_rejects_changed_semantic_dependency_bindings(binding):
    original = replay_payload()
    if binding == "terminal_policy_order":
        second_policy = deepcopy(original["requiredArtifacts"][2])
        second_policy["artifactId"] = uid(964)
        original["requiredArtifacts"].append(second_policy)
        original["terminalPolicyArtifactIds"].append(uid(964))
    expected, contents, calls = _replay_authority(original)
    payload = deepcopy(original)
    if binding == "engine_seed":
        payload["engineSeedArtifactId"] = uid(963)
    else:
        payload["terminalPolicyArtifactIds"].reverse()
    policy = assess_replay(
        ReplayManifest.model_validate(payload),
        expected_artifact_digests=expected,
        artifact_bytes=contents,
        expected_call_attempts=calls,
        expected_versions=REPLAY_VERSIONS,
        expected_artifact_schema_versions=_schema_versions(original),
        expected_manifest_digest=_replay_digest(original),
    )
    assert policy.status == "EXACT_UNAVAILABLE"
    assert policy.error_code == "REPLAY_INCOMPLETE"


def test_latest_restore_derives_exactly_the_next_world_epoch():
    command = RestoreCommand.model_validate(restore_payload())
    plan = plan_restore(
        command,
        pre_restore_checkpoint=_pre_restore_checkpoint(),
        target_world_id=uid(10),
        target_run_id=uid(11),
        target_branch_id=uid(12),
        source_world_epoch=1,
    )
    assert plan.source_world_epoch == 1
    assert plan.target_world_epoch == 2
    invalid = plan.model_dump(mode="json") | {"targetWorldEpoch": 1}
    with pytest.raises(ValidationError, match="currentEpoch"):
        RestorePlan.model_validate(invalid)
    with pytest.raises(ValueError, match="overflow"):
        plan_restore(
            command,
            pre_restore_checkpoint=_pre_restore_checkpoint(),
            target_world_id=uid(10),
            target_run_id=uid(11),
            target_branch_id=uid(12),
            source_world_epoch=2**53 - 1,
        )
