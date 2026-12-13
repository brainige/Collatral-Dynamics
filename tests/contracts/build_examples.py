import json
from copy import deepcopy
from pathlib import Path

from factories import (
    because_payload,
    checkpoint_payload,
    claim_payload,
    export_payload,
    grant_payload,
    llm_call_payload,
    llm_slot_payload,
    memory_payload,
    person_payload,
    replay_payload,
    restore_payload,
    tool_call_payload,
    tool_result_payload,
    uid,
    web_evidence_payload,
    world_event_payload,
)
from pydantic import ValidationError

from contracts.models import PopulationConfig
from contracts.models.registry import CONTRACT_MODELS


def valid_payloads() -> dict[str, dict[str, object]]:
    return {
        "ApiErrorResponse": {
            "error": {
                "code": "REPLAY_INCOMPLETE",
                "message": "Exact replay is incomplete.",
                "details": {"artifactCount": 1},
            }
        },
        "Because": because_payload(),
        "CheckpointRef": checkpoint_payload(),
        "Claim": claim_payload(),
        "EngineEventEvidence": {
            "type": "ENGINE_EVENT",
            "worldId": uid(10),
            "eventId": uid(1000),
        },
        "EvidenceRef": web_evidence_payload(),
        "ExportManifest": export_payload(),
        "LlmCallRecord": llm_call_payload(),
        "LlmSlotConfig": llm_slot_payload(),
        "MemoryRecord": memory_payload(),
        "Money": {"amountMinor": "125", "currency": "USD"},
        "PersonState": person_payload(),
        "PopulationBaseChanged": {
            "oldBasePopulation": 25,
            "newBasePopulation": 51,
            "newBirthAllowance": 10,
            "newCeiling": 61,
        },
        "PopulationConfig": PopulationConfig.for_base(25, record_id=uid(30)).model_dump(
            mode="json"
        ),
        "PrivateDataGrant": grant_payload(),
        "ReplayManifest": replay_payload(),
        "RestoreCommand": restore_payload(),
        "SimulatedOpinionEvidence": {
            "type": "SIMULATED_OPINION",
            "personId": uid(100),
            "runId": uid(11),
            "opinionScale": {"minimum": -100, "maximum": 100},
            "value": -60,
            "conversationId": uid(400),
        },
        "ToolCall": tool_call_payload(),
        "ToolResult": tool_result_payload(),
        "UserInputEvidence": {
            "type": "USER_INPUT",
            "text": "Synthetic input",
            "privacyClass": "STANDARD",
        },
        "VersionedPayload": {"version": 1, "data": {"result": "unchanged"}},
        "WebSourceEvidence": web_evidence_payload(),
        "WorldEvent": world_event_payload(),
    }


def main() -> None:
    assert set(valid_payloads()) == set(CONTRACT_MODELS)
    destination = Path(__file__).resolve().parents[2] / "contracts" / "examples"
    for name, adapter in CONTRACT_MODELS.items():
        valid = valid_payloads()[name]
        adapter.validate_python(valid)
        invalid = deepcopy(valid)
        invalid["unknownBoundaryField"] = None
        try:
            adapter.validate_python(invalid)
        except ValidationError:
            pass
        else:
            raise AssertionError(f"Invalid example accepted for {name}")
        for kind, payload in (("valid", valid), ("invalid", invalid)):
            folder = destination / kind
            folder.mkdir(parents=True, exist_ok=True)
            (folder / f"{name}.json").write_text(
                json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
                newline="\n",
            )
    print(f"Wrote {len(CONTRACT_MODELS) * 2} synthetic contract examples.")


if __name__ == "__main__":
    main()
