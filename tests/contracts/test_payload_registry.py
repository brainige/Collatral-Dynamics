from typing import Literal

import pytest
from factories import tool_call_payload, world_event_payload
from pydantic import ValidationError

from contracts.models import ToolCall, WorldEvent, sha256_digest
from contracts.models.base import ContractModel, NonEmptyText
from contracts.models.common import canonical_json_bytes
from contracts.validation.payloads import PayloadRegistry


class DestinationArguments(ContractModel):
    destination: NonEmptyText


class SyntheticEventPayload(ContractModel):
    result: Literal["unchanged"]


def test_registered_tool_schema_accepts_valid_arguments_and_rejects_unknown_fields():
    registry = PayloadRegistry()
    registry.register_tool("move_person", 1, DestinationArguments)
    call = ToolCall.model_validate(tool_call_payload())
    validated = registry.validate_tool_call(call)
    assert isinstance(validated, DestinationArguments)
    with pytest.raises(ValidationError):
        registry.validate_tool_call(
            ToolCall.model_validate(
                tool_call_payload()
                | {
                    "arguments": {
                        "version": 1,
                        "data": {"destination": "market", "path": "../../outside"},
                    }
                }
            )
        )


def test_unregistered_tool_or_version_fails_closed_before_arguments_are_used():
    registry = PayloadRegistry()
    call = ToolCall.model_validate(tool_call_payload())
    with pytest.raises(ValueError, match="TOOL_NOT_FOUND"):
        registry.validate_tool_call(call)
    registry.register_tool("move_person", 2, DestinationArguments)
    with pytest.raises(ValueError, match="TOOL_VERSION_UNSUPPORTED"):
        registry.validate_tool_call(call)


def test_registered_event_schema_validates_typed_payloads():
    registry = PayloadRegistry()
    registry.register_event("SYNTHETIC_EVENT", 1, SyntheticEventPayload)
    event = WorldEvent.model_validate(world_event_payload())
    assert isinstance(registry.validate_event(event), SyntheticEventPayload)
    changed = world_event_payload()
    changed["payload"]["data"]["unexpected"] = True
    changed["payloadHash"] = sha256_digest(canonical_json_bytes(changed["payload"]))
    changed_event = WorldEvent.model_validate(changed)
    with pytest.raises(ValidationError):
        registry.validate_event(changed_event)


def test_unregistered_event_fails_closed_and_duplicate_registration_cannot_replace_schema():
    registry = PayloadRegistry()
    event = WorldEvent.model_validate(world_event_payload())
    with pytest.raises(ValueError, match="EVENT_VERSION_UNSUPPORTED"):
        registry.validate_event(event)
    registry.register_event("SYNTHETIC_EVENT", 1, SyntheticEventPayload)
    with pytest.raises(ValueError, match="already registered"):
        registry.register_event("SYNTHETIC_EVENT", 1, SyntheticEventPayload)
