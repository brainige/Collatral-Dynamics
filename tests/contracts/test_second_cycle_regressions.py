from copy import deepcopy

import pytest
from factories import (
    checkpoint_payload,
    claim_payload,
    llm_call_payload,
    llm_slot_payload,
    memory_payload,
    person_payload,
    restore_payload,
    uid,
    world_event_payload,
)
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema import ValidationError as JsonSchemaValidationError
from test_restore_export_replay import _export_with_authority, _pre_restore_checkpoint
from test_schema_and_api import _valid_example

from contracts.models import (
    MemoryRecord,
    RestoreCommand,
    WorldEvent,
    allocate_checkpoint_handle,
    plan_restore,
)
from contracts.models.registry import CONTRACT_MODELS
from contracts.validation.schemas import schema_for_model


def assert_both_reject(model_name, payload):
    with pytest.raises(ValueError):
        CONTRACT_MODELS[model_name].validate_python(payload)
    validator = Draft202012Validator(schema_for_model(model_name), format_checker=FormatChecker())
    with pytest.raises(JsonSchemaValidationError):
        validator.validate(payload)


def valid(model_name):
    return deepcopy(_valid_example(model_name))


@pytest.mark.parametrize("key", ["secretKey", "clientSecretKey", "prefix" + chr(10) + "secretKey"])
def test_secret_key_variants_fail_both_validators(key):
    assert_both_reject("VersionedPayload", {"version": 1, "data": {key: "synthetic"}})


@pytest.mark.parametrize(
    "data",
    [
        {"apiKey": "synthetic"},
        {"number": 2**53},
        {"number": float(2**53)},
        {"message": "password=synthetic"},
        {"message": "secretKey=synthetic"},
        {"message": "secret=synthetic"},
        {"message": "token=synthetic"},
        {"message": "access token: synthetic"},
        {"message": "private key: synthetic"},
    ],
)
def test_generic_payload_schema_keeps_credential_and_number_boundaries(data):
    assert_both_reject("VersionedPayload", {"version": 1, "data": data})


def test_generic_json_depth_is_bounded_in_both_validators():
    deep = value = {}
    for _ in range(33):
        value["next"] = {}
        value = value["next"]
    assert_both_reject("VersionedPayload", {"version": 1, "data": deep})


def test_supported_generic_json_passes_both_validators():
    payload = {
        "version": 1,
        "data": {
            "text": "ordinary",
            "number": 0.5,
            "nested": [1, True, None, {"key": "ordinary"}],
        },
    }
    CONTRACT_MODELS["VersionedPayload"].validate_python(payload)
    Draft202012Validator(schema_for_model("VersionedPayload")).validate(payload)


@pytest.mark.parametrize(
    "parameters",
    [
        {"headers": {"authorization": "synthetic"}},
        {"key": "synthetic"},
        {"auth": "synthetic"},
    ],
)
def test_provider_json_schema_keeps_header_and_ambiguous_key_boundaries(parameters):
    assert_both_reject("LlmCallRecord", llm_call_payload() | {"parameters": parameters})


@pytest.mark.parametrize(
    "content",
    [
        "key=synthetic",
        "auth: synthetic",
        "token=synthetic",
        "access token: synthetic",
        "credential=synthetic",
        "cookie: synthetic",
        "private key: synthetic",
    ],
)
def test_request_messages_reject_ambiguous_credentials_in_both_validators(content):
    payload = llm_call_payload()
    payload["requestMessages"][0]["content"] = content
    assert_both_reject("LlmCallRecord", payload)


def test_empty_chat_content_is_rejected_by_both_validators():
    payload = llm_call_payload()
    payload["requestMessages"][0]["content"] = ""
    assert_both_reject("LlmCallRecord", payload)


def test_unsuccessful_call_requires_an_error_class_when_errors_are_empty():
    payload = llm_call_payload() | {
        "status": "REJECTED",
        "providerErrorClass": None,
        "validationErrors": [],
    }
    del payload["providerErrorClass"]
    assert_both_reject("LlmCallRecord", payload)


def test_world_event_random_fields_are_paired_in_both_validators():
    payload = world_event_payload()
    del payload["randomDrawIndex"]
    assert_both_reject("WorldEvent", payload)
    payload = world_event_payload()
    del payload["seedStreamId"]
    assert_both_reject("WorldEvent", payload)
    for field in ["seedStreamId", "randomDrawIndex"]:
        payload = world_event_payload()
        payload["seedStreamId"] = None
        payload["randomDrawIndex"] = None
        CONTRACT_MODELS["WorldEvent"].validate_python(payload)
        Draft202012Validator(schema_for_model("WorldEvent")).validate(payload)
        del payload[field]
        CONTRACT_MODELS["WorldEvent"].validate_python(payload)
        Draft202012Validator(schema_for_model("WorldEvent")).validate(payload)


@pytest.mark.parametrize(
    ("field", "key", "value"),
    [
        ("traits", "", 101),
        ("needs", "hunger", -1),
        ("relationships", uid(101), 101),
        ("relationships", uid(1000).upper(), 50),
    ],
)
def test_person_map_keys_and_values_follow_both_validators(field, key, value):
    payload = person_payload()
    payload[field] = {key: value}
    assert_both_reject("PersonState", payload)


def test_population_change_band_is_enforced_by_both_validators():
    payload = valid("PopulationBaseChanged")
    payload.update({"newBasePopulation": 50, "newBirthAllowance": 20, "newCeiling": 70})
    assert_both_reject("PopulationBaseChanged", payload)


def test_claim_run_ids_are_unique_in_both_validators():
    payload = claim_payload()
    payload["sourceRunIds"] = [uid(11), uid(11)]
    assert_both_reject("Claim", payload)


@pytest.mark.parametrize("host", ["127.999.999.999", "127.000.000.001", "[0:0:0:0:0:0:0:1]"])
def test_loopback_schema_requires_canonical_numeric_octets(host):
    assert_both_reject("LlmSlotConfig", llm_slot_payload() | {"baseUrl": f"http://{host}/v1"})


def test_approved_semantic_rng_stream_ids_are_supported():
    payload = world_event_payload() | {"seedStreamId": "person/stable-design-person-id/quiet-mood"}
    event = WorldEvent.model_validate(payload)
    assert event.seed_stream_id == "person/stable-design-person-id/quiet-mood"
    Draft202012Validator(schema_for_model("WorldEvent")).validate(payload)


@pytest.mark.parametrize("field", ["region", "title"])
def test_required_web_evidence_context_cannot_be_omitted(field):
    payload = valid("WebSourceEvidence")
    del payload[field]
    assert_both_reject("WebSourceEvidence", payload)


def test_simulated_opinion_requires_its_conversation_reference():
    payload = valid("SimulatedOpinionEvidence")
    del payload["conversationId"]
    assert_both_reject("SimulatedOpinionEvidence", payload)


def test_checkpoint_exhaustion_returns_the_stable_machine_code():
    with pytest.raises(ValueError, match=r"^CHECKPOINT_ID_EXHAUSTED$"):
        allocate_checkpoint_handle("f" * 64, {"ZZZZZZ"})


def test_semver_rejects_numeric_prerelease_leading_zeroes_in_both_validators():
    assert_both_reject("CheckpointRef", checkpoint_payload() | {"contractVersion": "1.0.0-01"})


def test_all_claim_statuses_resolve_private_provenance():
    from contracts.models import Claim, assert_claim_supported
    from contracts.models.evidence import evidence_digest

    claim = Claim.model_validate(
        claim_payload()
        | {
            "status": "UNVERIFIED",
            "uncertaintyNote": "Synthetic uncertainty",
            "trustSource": "MODEL",
        }
    )
    digest = evidence_digest(claim.evidence_refs[0])
    with pytest.raises(ValueError, match="PRIVATE_DERIVED"):
        assert_claim_supported(
            claim,
            verified_evidence_digests=set(),
            evidence_privacy={digest: "PRIVATE_SOURCE"},
            evidence_trust={digest: "WEB"},
        )


def test_user_content_cannot_become_engine_trust():
    from contracts.models import assert_memory_sources

    memory = MemoryRecord.model_validate(memory_payload())
    with pytest.raises(ValueError, match="trust"):
        assert_memory_sources(
            memory,
            owner_experience_ids={uid(1000)},
            accepted_information_event_ids=set(),
            world_id=uid(10),
            source_privacy={uid(1000): "STANDARD"},
            source_trust={uid(1000): "USER"},
        )


def test_export_rejects_unlisted_actual_artifact_bytes():
    from contracts.models import assert_export_authority

    manifest, authority = _export_with_authority()
    authority["artifact_bytes"][uid(999)] = b"unlisted private artifact"
    with pytest.raises(ValueError, match="artifact set"):
        assert_export_authority(manifest, **authority)


def test_branch_restore_cannot_reuse_the_selected_source_branch():
    command = RestoreCommand.model_validate(
        restore_payload() | {"mode": "BRANCH", "branchId": uid(99)}
    )
    with pytest.raises(ValueError, match="new IDs"):
        plan_restore(
            command,
            pre_restore_checkpoint=_pre_restore_checkpoint(),
            target_world_id=uid(20),
            target_run_id=uid(21),
            target_branch_id=uid(99),
            source_world_epoch=8,
        )


@pytest.mark.parametrize(
    "url",
    [
        "https://api.example.com/v1/api_key=synthetic",
        "https://api.example.com/v1/key%3Dsynthetic",
        "https://api.example.com/v1/token=synthetic",
        "https://api.example.com/v1/access_token=synthetic",
        "https://api.example.com/v1/private_key=synthetic",
    ],
)
def test_provider_url_paths_cannot_store_credentials(url):
    assert_both_reject("LlmSlotConfig", llm_slot_payload() | {"baseUrl": url})


@pytest.mark.parametrize("model_text", ["api_key=synthetic", "authorization: synthetic"])
@pytest.mark.parametrize("model_name", ["LlmSlotConfig", "LlmCallRecord"])
def test_model_metadata_rejects_credential_text(model_name, model_text):
    payload = llm_slot_payload() if model_name == "LlmSlotConfig" else llm_call_payload()
    payload["model"] = model_text
    assert_both_reject(model_name, payload)
