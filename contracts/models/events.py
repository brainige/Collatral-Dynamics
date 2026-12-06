from typing import Annotated

from pydantic import Field, StringConstraints, model_validator

from contracts.models.base import (
    ContentRecord,
    Int64String,
    OpaqueId,
    SemanticStreamId,
    Sha256Hex,
    UtcDateTime,
)
from contracts.models.checkpoint import sha256_digest
from contracts.models.common import VersionedPayload, canonical_json_bytes

type EventType = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{1,99}$")]


class WorldEvent(ContentRecord):
    event_id: OpaqueId
    world_id: OpaqueId
    run_id: OpaqueId
    branch_id: OpaqueId
    event_type: EventType = Field(alias="type")
    sequence: Int64String
    sim_time_us: Int64String
    recorded_at: UtcDateTime
    actor_person_id: OpaqueId | None = None
    causation_event_id: OpaqueId | None = None
    correlation_id: OpaqueId | None = None
    payload: VersionedPayload
    payload_hash: Sha256Hex
    previous_event_hash: Sha256Hex
    seed_stream_id: SemanticStreamId | None = None
    random_draw_index: Int64String | None = None

    @model_validator(mode="after")
    def verified_event(self):
        actual_hash = sha256_digest(canonical_json_bytes(self.payload.model_dump(mode="json")))
        if actual_hash != self.payload_hash:
            raise ValueError("payloadHash does not match the versioned payload")
        if (self.seed_stream_id is None) != (self.random_draw_index is None):
            raise ValueError("seedStreamId and randomDrawIndex must appear together")
        return self
