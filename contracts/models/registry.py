from pydantic import TypeAdapter

from contracts.api.errors import ApiErrorResponse
from contracts.models.checkpoint import CheckpointRef
from contracts.models.common import Money, VersionedPayload
from contracts.models.events import WorldEvent
from contracts.models.evidence import (
    Claim,
    EngineEventEvidence,
    EvidenceRef,
    SimulatedOpinionEvidence,
    UserInputEvidence,
    WebSourceEvidence,
)
from contracts.models.exports import ExportManifest
from contracts.models.llm import LlmCallRecord, LlmSlotConfig
from contracts.models.people import MemoryRecord, PersonState
from contracts.models.population import PopulationBaseChanged, PopulationConfig
from contracts.models.privacy import PrivateDataGrant
from contracts.models.replay import ReplayManifest
from contracts.models.restore import RestoreCommand
from contracts.models.tools import Because, ToolCall, ToolResult

_TARGETS = {
    "ApiErrorResponse": ApiErrorResponse,
    "Because": Because,
    "CheckpointRef": CheckpointRef,
    "Claim": Claim,
    "EngineEventEvidence": EngineEventEvidence,
    "EvidenceRef": EvidenceRef,
    "ExportManifest": ExportManifest,
    "LlmCallRecord": LlmCallRecord,
    "LlmSlotConfig": LlmSlotConfig,
    "MemoryRecord": MemoryRecord,
    "Money": Money,
    "PersonState": PersonState,
    "PopulationBaseChanged": PopulationBaseChanged,
    "PopulationConfig": PopulationConfig,
    "PrivateDataGrant": PrivateDataGrant,
    "ReplayManifest": ReplayManifest,
    "RestoreCommand": RestoreCommand,
    "SimulatedOpinionEvidence": SimulatedOpinionEvidence,
    "ToolCall": ToolCall,
    "ToolResult": ToolResult,
    "UserInputEvidence": UserInputEvidence,
    "VersionedPayload": VersionedPayload,
    "WebSourceEvidence": WebSourceEvidence,
    "WorldEvent": WorldEvent,
}
CONTRACT_MODELS = {name: TypeAdapter(target) for name, target in _TARGETS.items()}
