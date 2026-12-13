import math

import pytest
from factories import (
    because_payload,
    llm_call_payload,
    llm_slot_payload,
    tool_call_payload,
    tool_result_payload,
    uid,
)
from pydantic import ValidationError

from contracts.models import (
    LlmCallRecord,
    LlmSlotConfig,
    ToolCall,
    ToolResult,
    assert_correction_allowed,
    assert_tool_call_fresh,
    assert_tool_call_idempotent,
    assert_tool_call_requirements,
)


def test_llm_slot_contains_environment_name_but_never_a_key_value():
    slot = LlmSlotConfig.model_validate(llm_slot_payload())
    assert slot.slot_id == 1
    assert slot.key_env_var == "LLM_SLOT_1_KEY"
    assert slot.base_url.path == "/v1"
    with pytest.raises(ValidationError):
        LlmSlotConfig.model_validate(llm_slot_payload() | {"apiKey": None})
    with pytest.raises(ValidationError):
        LlmSlotConfig.model_validate(llm_slot_payload() | {"keyEnvVar": "bad name"})


@pytest.mark.parametrize("slot_id", ["slot-1", 0, 6])
def test_llm_slot_rejects_non_numeric_or_out_of_range_ids(slot_id):
    with pytest.raises(ValidationError):
        LlmSlotConfig.model_validate(llm_slot_payload() | {"slotId": slot_id})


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
def test_llm_slot_rejects_unsafe_or_credential_bearing_urls(url):
    with pytest.raises(ValidationError):
        LlmSlotConfig.model_validate(llm_slot_payload() | {"baseUrl": url})


def test_loopback_http_slot_is_allowed_for_the_local_provider_profile():
    slot = LlmSlotConfig.model_validate(
        llm_slot_payload() | {"baseUrl": "http://127.0.0.1:11434/v1"}
    )
    assert slot.base_url.host == "127.0.0.1"


def test_llm_call_round_trip_preserves_run_attempt_response_and_usage():
    call = LlmCallRecord.model_validate(llm_call_payload())
    assert call.status == "ACCEPTED"
    assert call.run_id == uid(11)
    assert call.slot_id == 1
    assert call.attempt == 0
    assert call.usage.total_tokens == 15
    assert call.model_dump(mode="json")["requestMessages"][0]["role"] == "USER"


def test_llm_optional_outcome_fields_can_be_omitted():
    payload = llm_call_payload() | {
        "status": "RETRIED",
        "providerErrorClass": "INVALID_OUTPUT",
    }
    for field in [
        "parentCallId",
        "rawResponse",
        "parsedResponse",
        "completedAt",
        "durationMs",
        "usage",
    ]:
        payload.pop(field)
    assert LlmCallRecord.model_validate(payload).status == "RETRIED"


def test_llm_call_accepts_retried_and_rejects_unapproved_lifecycle_states():
    retried = LlmCallRecord.model_validate(
        llm_call_payload()
        | {
            "status": "RETRIED",
            "parsedResponse": None,
            "providerErrorClass": "INVALID_OUTPUT",
        }
    )
    assert retried.status == "RETRIED"
    for status in ["RECEIVED", "VALIDATED", "DISPATCHED", "RESPONSE_RECEIVED", "RETRY_SCHEDULED"]:
        with pytest.raises(ValidationError):
            LlmCallRecord.model_validate(llm_call_payload() | {"status": status})
    with pytest.raises(ValidationError):
        LlmCallRecord.model_validate(llm_call_payload() | {"requestId": uid(901)})


def test_llm_record_rejects_nested_credentials_and_non_finite_json():
    payload = llm_call_payload()
    payload["parameters"] = {"request": {"Authorization": None}}
    with pytest.raises(ValidationError, match="Credential-bearing"):
        LlmCallRecord.model_validate(payload)
    payload = llm_call_payload()
    payload["parameters"] = {"temperature": math.nan}
    with pytest.raises(ValidationError, match="finite"):
        LlmCallRecord.model_validate(payload)


@pytest.mark.parametrize("key", ["x-api-key", "access_token", "providerApiKey", "key", "auth"])
def test_llm_record_rejects_common_credential_key_variants(key):
    payload = llm_call_payload()
    payload["parsedResponse"] = {"result": {key: "synthetic-placeholder"}}
    with pytest.raises(ValidationError, match="Credential-bearing"):
        LlmCallRecord.model_validate(payload)


def test_llm_validation_errors_use_fixed_messages_and_structured_paths():
    payload = llm_call_payload()
    payload["validationErrors"] = [
        {
            "code": "INVALID_OUTPUT",
            "path": "choices.0.message",
            "message": "api_key=synthetic-placeholder",
        }
    ]
    with pytest.raises(ValidationError):
        LlmCallRecord.model_validate(payload)
    payload["validationErrors"][0].update(
        {
            "path": "api_key=synthetic-placeholder",
            "message": "The value failed contract validation.",
        }
    )
    with pytest.raises(ValidationError):
        LlmCallRecord.model_validate(payload)
    payload["validationErrors"][0]["path"] = "choices[0].message"
    assert LlmCallRecord.model_validate(payload).validation_errors[0].message == (
        "The value failed contract validation."
    )


def test_llm_record_does_not_store_provider_headers_or_credential_text():
    payload = llm_call_payload()
    payload["rawResponse"] = {"headers": {"content-type": "application/json"}}
    with pytest.raises(ValidationError, match="header"):
        LlmCallRecord.model_validate(payload)
    payload = llm_call_payload()
    payload["requestMessages"] = [
        {"role": "USER", "content": "Authorization: " + "Bearer " + "***"}
    ]
    with pytest.raises(ValidationError, match="Credential-bearing"):
        LlmCallRecord.model_validate(payload)


def test_accepted_call_requires_a_parsed_response():
    payload = llm_call_payload()
    payload["parsedResponse"] = None
    with pytest.raises(ValidationError, match="ACCEPTED"):
        LlmCallRecord.model_validate(payload)


def test_life_changing_tool_call_requires_evidence_and_heavy_action_requires_pressure():
    call = ToolCall.model_validate(tool_call_payload())
    assert call.run_id == uid(11)
    assert call.person_id == uid(100)
    assert call.expected_world_revision == 0
    assert_tool_call_requirements(
        call, life_changing=True, heavy=True, pressure_assessment_valid=True
    )
    without_reason = ToolCall.model_validate(tool_call_payload() | {"because": None})
    with pytest.raises(ValueError, match="Because"):
        assert_tool_call_requirements(
            without_reason, life_changing=True, heavy=False, pressure_assessment_valid=False
        )
    with pytest.raises(ValueError, match="pressure"):
        assert_tool_call_requirements(
            call, life_changing=True, heavy=True, pressure_assessment_valid=False
        )
    weak_because = because_payload()
    weak_because["pressureEvidenceRefs"] = weak_because["pressureEvidenceRefs"][:1]
    weak_call = ToolCall.model_validate(tool_call_payload() | {"because": weak_because})
    with pytest.raises(ValueError, match="at least two"):
        assert_tool_call_requirements(
            weak_call, life_changing=True, heavy=True, pressure_assessment_valid=True
        )


@pytest.mark.parametrize("kind", ["PERSON", "EXPERIENCE", "SECRET", "RUMOUR", "TRAIT", "ROUTINE"])
def test_because_accepts_only_the_approved_world_pack_evidence_kinds(kind):
    reason = because_payload()
    reason["evidenceRefs"][0]["kind"] = kind
    assert ToolCall.model_validate(tool_call_payload() | {"because": reason}).because is not None
    reason["evidenceRefs"][0]["kind"] = "WEB_SOURCE"
    with pytest.raises(ValidationError):
        ToolCall.model_validate(tool_call_payload() | {"because": reason})


def test_world_pack_evidence_requires_raw_source_events_and_rejects_aliases():
    reason = because_payload()
    reason["evidenceRefs"][0]["kind"] = "TRAIT"
    reason["evidenceRefs"][0]["sourceEventId"] = None
    with pytest.raises(ValidationError, match="sourceEventId"):
        ToolCall.model_validate(tool_call_payload() | {"because": reason})

    aliased = because_payload()
    aliased["pressureEvidenceRefs"][1]["sourceEventId"] = aliased["pressureEvidenceRefs"][0][
        "sourceEventId"
    ]
    with pytest.raises(ValidationError, match="same source event"):
        ToolCall.model_validate(tool_call_payload() | {"because": aliased})


def test_because_rejects_another_persons_evidence():
    reason = because_payload()
    reason["evidenceRefs"][0]["ownerPersonId"] = uid(101)
    with pytest.raises(ValidationError, match="owner"):
        ToolCall.model_validate(tool_call_payload() | {"because": reason})


def test_tool_call_revision_and_idempotency_rules_are_machine_checkable():
    call = ToolCall.model_validate(tool_call_payload())
    assert_tool_call_fresh(call, current_world_revision=0)
    with pytest.raises(ValueError, match="REVISION_CONFLICT"):
        assert_tool_call_fresh(call, current_world_revision=1)
    retry = ToolCall.model_validate(tool_call_payload() | {"expectedWorldRevision": 8})
    assert_tool_call_idempotent(call, retry)
    changed = tool_call_payload()
    changed["arguments"]["data"]["destination"] = "station"
    changed_call = ToolCall.model_validate(changed)
    with pytest.raises(ValueError, match="IDEMPOTENCY_PAYLOAD_MISMATCH"):
        assert_tool_call_idempotent(call, changed_call)


def test_second_correction_is_rejected():
    call = ToolCall.model_validate(tool_call_payload() | {"correctionAttempt": 1})
    assert_correction_allowed(call, prior_rejected_attempt=0)
    with pytest.raises(ValueError, match="CORRECTION_LIMIT_REACHED"):
        assert_correction_allowed(call, prior_rejected_attempt=1)
    with pytest.raises(ValidationError):
        ToolCall.model_validate(tool_call_payload() | {"correctionAttempt": 2})


def test_tool_result_status_and_invariants_must_agree():
    result = ToolResult.model_validate(tool_result_payload())
    assert result.resulting_event_ids == (uid(1000),)
    rejected = tool_result_payload() | {
        "status": "REJECTED",
        "resultingEventIds": [],
        "errorCode": "ACTION_IMPOSSIBLE",
        "failedInvariant": "The synthetic destination is unavailable.",
    }
    assert ToolResult.model_validate(rejected).status == "REJECTED"
    with pytest.raises(ValidationError, match="failedInvariant"):
        ToolResult.model_validate(rejected | {"failedInvariant": None})
    with pytest.raises(ValidationError, match="resultingEventIds"):
        ToolResult.model_validate(tool_result_payload() | {"resultingEventIds": []})


@pytest.mark.parametrize("status", ["REJECTED", "CORRECTION_REQUIRED", "FAILED"])
def test_every_non_applied_tool_result_has_an_error_invariant_and_no_effects(status):
    payload = tool_result_payload() | {
        "status": status,
        "resultingEventIds": [],
        "errorCode": "ACTION_IMPOSSIBLE",
        "failedInvariant": "The synthetic precondition failed.",
    }
    assert ToolResult.model_validate(payload).status == status
    with pytest.raises(ValidationError, match="failedInvariant"):
        ToolResult.model_validate(payload | {"failedInvariant": None})
    with pytest.raises(ValidationError, match="resultingEventIds"):
        ToolResult.model_validate(payload | {"resultingEventIds": [uid(1000)]})
