import hashlib
import json
from uuid import UUID


def uid(number: int) -> str:
    return str(UUID(int=number, version=4))


def envelope(number: int = 1) -> dict[str, object]:
    return {
        "schemaVersion": 1,
        "contractVersion": "1.0.0",
        "id": uid(number),
        "revision": 0,
        "privacyClass": "STANDARD",
        "trustSource": "ENGINE",
    }


def checkpoint_payload() -> dict[str, object]:
    return {
        **envelope(),
        "checkpointId": "000000",
        "contentDigest": "0" * 64,
        "worldId": uid(10),
        "runId": uid(11),
        "branchId": uid(12),
        "sequence": "0",
        "simTimeUs": "0",
        "createdAt": "2026-11-28T10:00:00Z",
        "kind": "DAY_GATE",
        "storageSizeBytes": 0,
    }


def person_payload() -> dict[str, object]:
    return {
        **envelope(),
        "personId": uid(100),
        "worldId": uid(10),
        "lifeStatus": "ALIVE",
        "birthSimTimeUs": "0",
        "deathSimTimeUs": None,
        "identityVersion": 1,
        "geneticsRef": uid(101),
        "traitSetRef": uid(102),
        "externalProfileRef": uid(103),
        "memoryPackId": uid(104),
        "traits": {"OPENNESS": 70},
        "traitsVersion": 1,
        "mood": {"valence": 0, "energy": 50},
        "relationships": {uid(101): 10},
        "lifeStage": "ADULT",
        "needs": {"hunger": 20},
        "routine": ["breakfast", "work"],
        "inventory": [{"itemId": uid(200), "quantity": 2}],
        "identityHistory": [
            {
                "revision": 0,
                "traitsVersion": 1,
                "geneticsRef": uid(101),
                "recordedAt": "2026-11-28T09:00:00Z",
            }
        ],
    }


def memory_payload() -> dict[str, object]:
    return {
        **envelope(),
        "memoryId": uid(500),
        "ownerPersonId": uid(100),
        "worldId": uid(10),
        "sourceExperienceEventIds": [uid(1000)],
        "sourceInformationEventIds": [],
        "memoryType": "EXPERIENCE",
        "content": "A synthetic event occurred.",
        "summary": "Synthetic event summary.",
        "subjectPersonIds": [uid(100)],
        "objectRefs": [{"kind": "EVENT", "referenceId": uid(1000)}],
        "sensitivity": 90,
        "importance": 60,
        "formedSimTimeUs": "0",
        "lastRecalledSimTimeUs": "0",
        "createdAt": "2026-11-28T10:00:00Z",
        "privacyClass": "STANDARD",
        "trustSource": "ENGINE",
    }


def world_event_payload() -> dict[str, object]:
    payload = {"version": 1, "data": {"result": "unchanged"}}
    payload_hash = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    return {
        **envelope(),
        "eventId": uid(1000),
        "worldId": uid(10),
        "runId": uid(11),
        "branchId": uid(12),
        "type": "SYNTHETIC_EVENT",
        "sequence": "1",
        "simTimeUs": "0",
        "recordedAt": "2026-11-28T10:00:00Z",
        "actorPersonId": uid(100),
        "causationEventId": None,
        "correlationId": uid(700),
        "payload": payload,
        "payloadHash": payload_hash,
        "previousEventHash": "a" * 64,
        "seedStreamId": uid(800),
        "randomDrawIndex": "0",
    }


def web_evidence_payload() -> dict[str, object]:
    return {
        "type": "WEB_SOURCE",
        "url": "https://example.com/research/source",
        "contentHash": "a" * 64,
        "accessedAt": "2026-11-28T10:00:00Z",
        "region": "global",
        "title": "Synthetic source",
        "publisher": "Example publisher",
    }


def claim_payload() -> dict[str, object]:
    return {
        **envelope(),
        "claimId": uid(600),
        "text": "A synthetic supported claim.",
        "evidenceRefs": [web_evidence_payload()],
        "sourceRunIds": [uid(11)],
        "status": "SUPPORTED",
        "uncertaintyNote": None,
        "trustSource": "MODEL",
    }


def grant_payload() -> dict[str, object]:
    return {
        **envelope(),
        "grantId": uid(700),
        "runId": uid(11),
        "sourceAttachmentId": uid(300),
        "grantedAt": "2026-11-28T10:00:00Z",
        "allowDerivedContent": True,
        "revokedAt": None,
        "settingsVersion": 1,
        "privacyClass": "PRIVATE_SOURCE",
        "trustSource": "USER",
    }


def record_envelope(number: int = 1) -> dict[str, object]:
    return {
        "schemaVersion": 1,
        "contractVersion": "1.0.0",
        "id": uid(number),
        "revision": 0,
    }


def llm_slot_payload() -> dict[str, object]:
    return {
        **record_envelope(),
        "slotId": 1,
        "baseUrl": "https://api.example.com/v1",
        "model": "synthetic-model",
        "rpm": 60,
        "enabled": True,
        "keyEnvVar": "LLM_SLOT_1_KEY",
        "maxRequestsPerRun": 1000,
        "maxTokensPerRun": 2000000,
        "timeoutMs": 30000,
        "maxConcurrency": 1,
    }


def llm_call_payload() -> dict[str, object]:
    return {
        **envelope(),
        "callId": uid(900),
        "runId": uid(11),
        "idempotencyKey": uid(902),
        "parentCallId": None,
        "attempt": 0,
        "slotId": 1,
        "provider": "example",
        "model": "synthetic-model",
        "requestMessages": [{"role": "USER", "content": "Synthetic request"}],
        "parameters": {"temperature": 0},
        "rawResponse": {"choices": []},
        "parsedResponse": {"status": "SYNTHETIC"},
        "providerErrorClass": None,
        "validationErrors": [],
        "startedAt": "2026-11-28T10:00:00Z",
        "completedAt": "2026-11-28T10:00:01Z",
        "durationMs": 1000,
        "contractVersion": "1.0.0",
        "harnessVersion": "1.0.0",
        "applicationVersion": "0.1.0",
        "usage": {"promptTokens": 10, "completionTokens": 5, "totalTokens": 15},
        "status": "ACCEPTED",
        "privacyClass": "STANDARD",
        "trustSource": "MODEL",
    }


def world_pack_evidence_payload(
    kind: str = "EXPERIENCE", evidence_number: int = 1001, event_number: int = 1000
) -> dict[str, object]:
    return {
        "kind": kind,
        "evidenceId": uid(evidence_number),
        "ownerPersonId": uid(100),
        "sourceEventId": uid(event_number),
    }


def because_payload() -> dict[str, object]:
    return {
        "personId": uid(100),
        "reasonText": "The actor has direct experience relevant to this action.",
        "evidenceRefs": [world_pack_evidence_payload()],
        "pressureEvidenceRefs": [
            world_pack_evidence_payload(),
            world_pack_evidence_payload("RUMOUR", 2001, 2000),
        ],
        "uncertainty": None,
    }


def tool_call_payload() -> dict[str, object]:
    return {
        **envelope(),
        "toolCallId": uid(910),
        "runId": uid(11),
        "correlationId": uid(911),
        "parentCallId": None,
        "toolName": "move_person",
        "personId": uid(100),
        "arguments": {"version": 1, "data": {"destination": "market"}},
        "expectedWorldRevision": 0,
        "idempotencyKey": uid(912),
        "because": because_payload(),
        "correctionAttempt": 0,
        "requestedAt": "2026-11-28T10:00:00Z",
        "trustSource": "MODEL",
    }


def tool_result_payload() -> dict[str, object]:
    return {
        **envelope(),
        "toolCallId": uid(910),
        "correlationId": uid(911),
        "status": "APPLIED",
        "resultingEventIds": [uid(1000)],
        "errorCode": None,
        "failedInvariant": None,
        "completedAt": "2026-11-28T10:00:01Z",
    }


def restore_payload() -> dict[str, object]:
    return {
        **envelope(),
        "worldId": uid(10),
        "runId": uid(11),
        "mode": "LATEST",
        "checkpointDigest": None,
        "branchId": None,
        "requestedAt": "2026-11-28T10:00:00Z",
        "idempotencyKey": uid(920),
    }


def export_payload() -> dict[str, object]:
    return {
        **envelope(),
        "exportId": uid(950),
        "worldId": uid(10),
        "runId": uid(11),
        "createdAt": "2026-11-28T10:00:00Z",
        "formatVersion": 1,
        "mode": "SAFE",
        "includedArtifacts": [
            {
                "artifactId": uid(951),
                "contentDigest": "e" * 64,
                "schemaVersion": 1,
                "privacyClass": "STANDARD",
                "trustSource": "ENGINE",
                "reviewedImportProjection": False,
            }
        ],
        "containsPrivateData": False,
        "containsModelCache": False,
        "matureContentFilter": "EXCLUDE",
        "matureContentAcknowledgementId": None,
        "completePrivateApprovalId": None,
    }


def replay_payload() -> dict[str, object]:
    return {
        **envelope(),
        "worldId": uid(10),
        "runId": uid(11),
        "branchId": uid(12),
        "worldEpoch": 0,
        "lineageDigest": "b" * 64,
        "status": "EXACT_AVAILABLE",
        "requiredArtifacts": [
            {
                "artifactId": uid(960),
                "contentDigest": "c" * 64,
                "schemaVersion": 1,
                "kind": "ENGINE_SEED",
                "present": True,
                "hashMatches": True,
            },
            {
                "artifactId": uid(961),
                "contentDigest": "c" * 64,
                "schemaVersion": 1,
                "kind": "EVENT_RANDOM_CONTEXT",
                "present": True,
                "hashMatches": True,
            },
            {
                "artifactId": uid(962),
                "contentDigest": "c" * 64,
                "schemaVersion": 1,
                "kind": "TERMINAL_POLICY",
                "present": True,
                "hashMatches": True,
            },
            {
                "artifactId": uid(963),
                "contentDigest": "c" * 64,
                "schemaVersion": 1,
                "kind": "CALL_ATTEMPT",
                "present": True,
                "hashMatches": True,
            },
            {
                "artifactId": uid(1),
                "contentDigest": "0" * 64,
                "schemaVersion": 1,
                "kind": "CHECKPOINT",
                "present": True,
                "hashMatches": True,
            },
        ],
        "logicalCallAttempts": [{"callId": uid(900), "attempt": 0, "artifactId": uid(963)}],
        "engineSeedArtifactId": uid(960),
        "eventRandomContextArtifactIds": [uid(961)],
        "terminalPolicyArtifactIds": [uid(962)],
        "eventHeadDigest": "d" * 64,
        "checkpointLineage": [checkpoint_payload()],
        "sourceEpochMappings": [],
        "harnessVersion": "1.0.0",
        "moduleSetVersion": "1.0.0",
        "applicationVersion": "0.1.0",
        "missingItems": [],
    }
