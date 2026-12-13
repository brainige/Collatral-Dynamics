import json

import pytest
from factories import uid
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema import ValidationError as JsonSchemaValidationError
from pydantic import ValidationError

from contracts.api.errors import ApiErrorResponse
from contracts.api.openapi import build_openapi_document
from contracts.migrations import migrate_payload
from contracts.models.registry import CONTRACT_MODELS
from contracts.validation.check_examples import EXAMPLES_DIR, check_examples
from contracts.validation.schemas import (
    check_generated,
    generate_schemas,
    schema_filename,
    schema_for_model,
)

EXPECTED_MODELS = {
    "ApiErrorResponse",
    "Because",
    "CheckpointRef",
    "Claim",
    "EngineEventEvidence",
    "EvidenceRef",
    "ExportManifest",
    "LlmCallRecord",
    "LlmSlotConfig",
    "MemoryRecord",
    "Money",
    "PersonState",
    "PopulationBaseChanged",
    "PopulationConfig",
    "PrivateDataGrant",
    "ReplayManifest",
    "RestoreCommand",
    "SimulatedOpinionEvidence",
    "ToolCall",
    "ToolResult",
    "UserInputEvidence",
    "VersionedPayload",
    "WebSourceEvidence",
    "WorldEvent",
}


def test_registry_covers_every_public_contract_envelope():
    assert set(CONTRACT_MODELS) == EXPECTED_MODELS


def test_generated_schemas_use_draft_2020_12_and_detect_stale_files(tmp_path):
    generated = generate_schemas(tmp_path)
    assert generated == len(EXPECTED_MODELS)
    assert check_generated(tmp_path)
    for name in EXPECTED_MODELS:
        schema = schema_for_model(name)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        Draft202012Validator.check_schema(schema)
    target = tmp_path / schema_filename("PersonState")
    target.write_text("{}\n", encoding="utf-8")
    assert not check_generated(tmp_path)


@pytest.mark.parametrize("amount", ["0", "125", str(2**63 - 1), str(-(2**63))])
def test_money_schema_accepts_signed_int64_boundaries(amount):
    validator = Draft202012Validator(schema_for_model("Money"), format_checker=FormatChecker())
    validator.validate({"amountMinor": amount, "currency": "USD"})


@pytest.mark.parametrize("amount", ["-0", "01", str(2**63), str(-(2**63) - 1)])
def test_money_schema_rejects_non_canonical_or_out_of_range_strings(amount):
    validator = Draft202012Validator(schema_for_model("Money"), format_checker=FormatChecker())
    with pytest.raises(JsonSchemaValidationError):
        validator.validate({"amountMinor": amount, "currency": "USD"})


@pytest.mark.parametrize("currency", ["ZZZ", "ZWL"])
def test_unassigned_and_historical_currency_codes_fail_both_validators(currency):
    _assert_both_reject("Money", {"amountMinor": "125", "currency": currency})


def test_special_list_one_currency_codes_pass_both_validators():
    for currency in ["XAD", "XAU", "XTS", "XXX"]:
        payload = {"amountMinor": "125", "currency": currency}
        CONTRACT_MODELS["Money"].validate_python(payload)
        validator = Draft202012Validator(schema_for_model("Money"), format_checker=FormatChecker())
        validator.validate(payload)


def test_every_schema_has_valid_and_invalid_examples():
    assert check_examples() == len(EXPECTED_MODELS) * 2


def _valid_example(model_name: str) -> dict[str, object]:
    return json.loads((EXAMPLES_DIR / "valid" / f"{model_name}.json").read_text(encoding="utf-8"))


def _assert_both_reject(model_name: str, payload: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        CONTRACT_MODELS[model_name].validate_python(payload)
    validator = Draft202012Validator(schema_for_model(model_name), format_checker=FormatChecker())
    with pytest.raises(JsonSchemaValidationError):
        validator.validate(payload)


@pytest.mark.parametrize(
    ("model_name", "field_name"),
    [
        ("Because", "evidenceRefs"),
        ("PersonState", "identityHistory"),
        ("ReplayManifest", "requiredArtifacts"),
        ("ReplayManifest", "terminalPolicyArtifactIds"),
        ("ReplayManifest", "checkpointLineage"),
    ],
)
def test_non_empty_arrays_are_rejected_by_both_validators(model_name, field_name):
    payload = _valid_example(model_name)
    payload[field_name] = []
    with pytest.raises(ValueError):
        CONTRACT_MODELS[model_name].validate_python(payload)
    validator = Draft202012Validator(schema_for_model(model_name), format_checker=FormatChecker())
    with pytest.raises(JsonSchemaValidationError):
        validator.validate(payload)


def test_safe_export_can_be_empty_after_every_private_artifact_is_stripped():
    payload = _valid_example("ExportManifest")
    payload["includedArtifacts"] = []
    CONTRACT_MODELS["ExportManifest"].validate_python(payload)
    validator = Draft202012Validator(
        schema_for_model("ExportManifest"), format_checker=FormatChecker()
    )
    validator.validate(payload)


@pytest.mark.parametrize(
    "opaque_id",
    ["00000000-0000-0000-0000-000000000000", uid(10).upper()],
)
def test_non_canonical_opaque_ids_fail_both_validators(opaque_id):
    payload = _valid_example("CheckpointRef")
    payload["worldId"] = opaque_id
    _assert_both_reject("CheckpointRef", payload)


def test_user_input_requires_exactly_one_source_in_both_validators():
    base = {"type": "USER_INPUT", "privacyClass": "STANDARD"}
    _assert_both_reject("UserInputEvidence", base)
    _assert_both_reject("UserInputEvidence", base | {"text": "synthetic", "attachmentId": uid(300)})
    for valid in [base | {"text": "synthetic"}, base | {"attachmentId": uid(300)}]:
        CONTRACT_MODELS["UserInputEvidence"].validate_python(valid)
        validator = Draft202012Validator(
            schema_for_model("UserInputEvidence"), format_checker=FormatChecker()
        )
        validator.validate(valid)


def test_core_cross_field_rules_are_enforced_by_both_validators():
    _assert_both_reject("VersionedPayload", {"version": 0, "data": {}})

    memory = _valid_example("MemoryRecord")
    memory["sourceExperienceEventIds"] = []
    memory["sourceInformationEventIds"] = []
    _assert_both_reject("MemoryRecord", memory)

    checkpoint = _valid_example("RestoreCommand")
    checkpoint["mode"] = "CHECKPOINT"
    checkpoint["checkpointDigest"] = None
    _assert_both_reject("RestoreCommand", checkpoint)

    branch = _valid_example("RestoreCommand")
    branch["mode"] = "BRANCH"
    branch["branchId"] = None
    _assert_both_reject("RestoreCommand", branch)

    grant = _valid_example("PrivateDataGrant")
    grant["privacyClass"] = "STANDARD"
    grant["trustSource"] = "MODEL"
    _assert_both_reject("PrivateDataGrant", grant)


@pytest.mark.parametrize(
    ("base", "allowance"),
    [(1, 20), (51, 5), (101, 10)],
)
def test_population_bands_are_enforced_by_both_validators(base, allowance):
    payload = _valid_example("PopulationConfig")
    payload["basePopulation"] = base
    payload["birthAllowance"] = allowance
    payload["ceiling"] = base + allowance
    _assert_both_reject("PopulationConfig", payload)


def test_population_ceiling_arithmetic_requires_the_shared_semantic_validator():
    payload = _valid_example("PopulationConfig")
    payload.update({"basePopulation": 25, "birthAllowance": 5, "ceiling": 100})
    with pytest.raises(ValueError, match="approved formula"):
        CONTRACT_MODELS["PopulationConfig"].validate_python(payload)


def _set_nested(payload, path, value):
    parts = path.split(".")
    current = payload
    for part in parts[:-1]:
        current = current[int(part)] if part.isdigit() else current[part]
    final = parts[-1]
    if final.isdigit():
        current[int(final)] = value
    else:
        current[final] = value


@pytest.mark.parametrize(
    ("model_name", "path"),
    [
        ("VersionedPayload", "version"),
        ("LlmCallRecord", "attempt"),
        ("LlmSlotConfig", "maxTokensPerRun"),
        ("PersonState", "inventory.0.quantity"),
        ("ExportManifest", "formatVersion"),
        ("ExportManifest", "includedArtifacts.0.schemaVersion"),
        ("ReplayManifest", "worldEpoch"),
        ("ReplayManifest", "logicalCallAttempts.0.attempt"),
        ("ReplayManifest", "requiredArtifacts.0.schemaVersion"),
        ("PrivateDataGrant", "settingsVersion"),
        ("SimulatedOpinionEvidence", "opinionScale.maximum"),
    ],
)
def test_json_numbers_cannot_exceed_the_javascript_safe_range(model_name, path):
    payload = _valid_example(model_name)
    _set_nested(payload, path, 2**53)
    _assert_both_reject(model_name, payload)


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.com/v1",
        "https://user@example.com/v1",
        "https://example.com/v1?credential=block",
        "https://example.com/v1#fragment",
        "ftp://example.com/v1",
    ],
)
def test_provider_url_safety_is_enforced_by_both_validators(url):
    _assert_both_reject("LlmSlotConfig", _valid_example("LlmSlotConfig") | {"baseUrl": url})


@pytest.mark.parametrize(
    "url",
    ["http://example.com/source", "ftp://example.com/source", "https://user@example.com/source"],
)
def test_web_evidence_url_safety_is_enforced_by_both_validators(url):
    _assert_both_reject("WebSourceEvidence", _valid_example("WebSourceEvidence") | {"url": url})


def test_contract_major_is_enforced_by_json_schema():
    payload = _valid_example("CheckpointRef")
    payload["contractVersion"] = "2.0.0"
    validator = Draft202012Validator(
        schema_for_model("CheckpointRef"), format_checker=FormatChecker()
    )
    with pytest.raises(JsonSchemaValidationError):
        validator.validate(payload)


def test_claim_status_and_private_derivation_are_enforced_by_both_validators():
    unsupported = _valid_example("Claim")
    unsupported["evidenceRefs"] = []
    _assert_both_reject("Claim", unsupported)
    private = _valid_example("Claim")
    private["evidenceRefs"] = [
        {"type": "USER_INPUT", "text": "Synthetic private source", "privacyClass": "PRIVATE_SOURCE"}
    ]
    _assert_both_reject("Claim", private)


def test_export_privacy_flags_and_safe_mode_are_enforced_by_both_validators():
    private_safe = _valid_example("ExportManifest")
    private_safe["includedArtifacts"][0]["privacyClass"] = "PRIVATE_DERIVED"
    private_safe["containsPrivateData"] = True
    _assert_both_reject("ExportManifest", private_safe)
    false_flag = _valid_example("ExportManifest")
    false_flag["containsPrivateData"] = True
    _assert_both_reject("ExportManifest", false_flag)


def test_export_conditional_approval_fields_are_required_by_both_validators():
    private = _valid_example("ExportManifest")
    private["includedArtifacts"][0]["privacyClass"] = "PRIVATE_DERIVED"
    private.update({"mode": "COMPLETE_PRIVATE", "containsPrivateData": True})
    del private["completePrivateApprovalId"]
    _assert_both_reject("ExportManifest", private)

    mature = _valid_example("ExportManifest")
    mature["matureContentFilter"] = "INCLUDE_WITH_ACKNOWLEDGEMENT"
    del mature["matureContentAcknowledgementId"]
    _assert_both_reject("ExportManifest", mature)

    imported = _valid_example("ExportManifest")
    imported["includedArtifacts"][0]["trustSource"] = "IMPORT"
    del imported["includedArtifacts"][0]["reviewedImportProjection"]
    _assert_both_reject("ExportManifest", imported)


def test_replay_status_is_enforced_by_both_validators():
    mismatch = _valid_example("ReplayManifest")
    mismatch["requiredArtifacts"][0]["hashMatches"] = False
    _assert_both_reject("ReplayManifest", mismatch)
    no_reason = _valid_example("ReplayManifest")
    no_reason["status"] = "EXACT_UNAVAILABLE"
    _assert_both_reject("ReplayManifest", no_reason)


def test_person_death_lifecycle_is_enforced_by_both_validators():
    payload = _valid_example("PersonState")
    payload["lifeStatus"] = "DEAD"
    _assert_both_reject("PersonState", payload)


def test_tool_failure_invariant_is_enforced_by_both_validators():
    payload = _valid_example("ToolResult")
    payload.update(
        {
            "status": "FAILED",
            "resultingEventIds": [],
            "errorCode": "ACTION_IMPOSSIBLE",
            "failedInvariant": None,
        }
    )
    _assert_both_reject("ToolResult", payload)


def test_llm_failure_evidence_is_enforced_by_both_validators():
    payload = _valid_example("LlmCallRecord")
    payload.update(
        {
            "status": "REJECTED",
            "parsedResponse": None,
            "providerErrorClass": None,
            "validationErrors": [],
        }
    )
    _assert_both_reject("LlmCallRecord", payload)


def test_fixed_error_message_is_enforced_by_both_validators():
    payload = {
        "error": {
            "code": "ACTION_IMPOSSIBLE",
            "message": "Exact replay is incomplete.",
            "details": {},
        }
    }
    _assert_both_reject("ApiErrorResponse", payload)


def test_openapi_31_composes_all_contract_schemas():
    document = build_openapi_document()
    assert document["openapi"] == "3.1.0"
    assert document["jsonSchemaDialect"] == "https://json-schema.org/draft/2020-12/schema"
    assert set(document["components"]["schemas"]) == EXPECTED_MODELS
    assert document["paths"] == {}
    json.dumps(document, allow_nan=False)


def _schema_references(node):
    if isinstance(node, dict):
        reference = node.get("$ref")
        if isinstance(reference, str):
            yield reference
        discriminator = node.get("discriminator")
        if isinstance(discriminator, dict):
            mapping = discriminator.get("mapping", {})
            yield from mapping.values()
        for value in node.values():
            yield from _schema_references(value)
    elif isinstance(node, list):
        for value in node:
            yield from _schema_references(value)


def _resolve_json_pointer(document, reference):
    assert reference.startswith("#/"), reference
    current = document
    for part in reference[2:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        assert isinstance(current, dict) and key in current, reference
        current = current[key]
    assert isinstance(current, dict), reference


def test_every_openapi_reference_and_discriminator_target_resolves():
    document = build_openapi_document()
    references = list(_schema_references(document))
    assert references
    for reference in references:
        _resolve_json_pointer(document, reference)


def test_common_error_envelope_has_stable_code_and_sanitised_details():
    error = ApiErrorResponse.model_validate(
        {
            "error": {
                "code": "REPLAY_INCOMPLETE",
                "message": "Exact replay is incomplete.",
                "details": {"artifactCount": 1},
            }
        }
    )
    assert error.error.code == "REPLAY_INCOMPLETE"
    with pytest.raises(ValueError, match="Credential-bearing"):
        ApiErrorResponse.model_validate(
            {
                "error": {
                    "code": "REPLAY_INCOMPLETE",
                    "message": "Exact replay is incomplete.",
                    "details": {"x-api-key": "synthetic-placeholder"},
                }
            }
        )


def test_error_messages_are_fixed_safe_text_and_request_id_is_not_required():
    generic = ApiErrorResponse.model_validate(
        {
            "error": {
                "code": "ACTION_IMPOSSIBLE",
                "message": "The operation could not be completed.",
                "details": {},
            }
        }
    )
    assert generic.error.code == "ACTION_IMPOSSIBLE"
    for message in [
        "Traceback: private file <local-path>",
        "Exact replay is incomplete.",
        "Provider response included private source text",
    ]:
        with pytest.raises(ValidationError):
            ApiErrorResponse.model_validate(
                {"error": {"code": "ACTION_IMPOSSIBLE", "message": message, "details": {}}}
            )
    with pytest.raises(ValidationError):
        ApiErrorResponse.model_validate(_valid_example("ApiErrorResponse") | {"requestId": uid(1)})


def test_migration_requires_an_explicit_path():
    payload = {"amountMinor": "1", "currency": "USD"}
    assert migrate_payload("Money", payload, "1.0.0", "1.0.0") == payload
    with pytest.raises(ValueError, match="No migration"):
        migrate_payload("Money", payload, "1.0.0", "2.0.0")
