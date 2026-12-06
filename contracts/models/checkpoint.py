import hashlib
import re
from enum import StrEnum
from typing import Annotated

from pydantic import Field, StringConstraints, model_validator

from contracts.models.base import (
    JSON_SAFE_INT_MAX,
    ContentRecord,
    Int64String,
    OpaqueId,
    Sha256Hex,
    UtcDateTime,
)

CHECKPOINT_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CHECKPOINT_WINDOW_BITS = 30
CHECKPOINT_WINDOW_COUNT = 8
type CrockfordHandle = Annotated[
    str, StringConstraints(pattern=r"^[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{6}$")
]


class CheckpointKind(StrEnum):
    DAY_GATE = "DAY_GATE"
    SLICE = "SLICE"
    CHAT_TURN = "CHAT_TURN"
    MANUAL = "MANUAL"
    PRE_CHANGE = "PRE_CHANGE"
    PRE_RESTORE = "PRE_RESTORE"
    PRE_SEARCH = "PRE_SEARCH"


def _digest_int(content_digest: str) -> int:
    if not re.fullmatch(r"[0-9a-f]{64}", content_digest):
        raise ValueError("Expected a lowercase SHA-256 digest")
    return int(content_digest, 16)


def checkpoint_handle(content_digest: str, window_index: int) -> str:
    if isinstance(window_index, bool) or not 0 <= window_index < CHECKPOINT_WINDOW_COUNT:
        raise ValueError("Checkpoint window index is outside the digest")
    shift = 256 - CHECKPOINT_WINDOW_BITS * (window_index + 1)
    window = (_digest_int(content_digest) >> shift) & ((1 << CHECKPOINT_WINDOW_BITS) - 1)
    return "".join(
        CHECKPOINT_ALPHABET[(window >> shift_bits) & 31] for shift_bits in range(25, -1, -5)
    )


def checkpoint_handle_candidates(content_digest: str) -> tuple[str, ...]:
    _digest_int(content_digest)
    return tuple(
        checkpoint_handle(content_digest, index) for index in range(CHECKPOINT_WINDOW_COUNT)
    )


def allocate_checkpoint_handle(content_digest: str, used_handles: set[str]) -> str:
    for handle in checkpoint_handle_candidates(content_digest):
        if handle not in used_handles:
            return handle
    raise ValueError("CHECKPOINT_ID_EXHAUSTED")


def sha256_digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class CheckpointRef(ContentRecord):
    checkpoint_id: CrockfordHandle
    content_digest: Sha256Hex
    world_id: OpaqueId
    run_id: OpaqueId
    branch_id: OpaqueId
    sequence: Int64String
    sim_time_us: Int64String
    created_at: UtcDateTime
    kind: CheckpointKind = Field(strict=False)
    storage_size_bytes: int = Field(ge=0, le=JSON_SAFE_INT_MAX)

    @model_validator(mode="after")
    def handle_matches_digest(self):
        if self.checkpoint_id not in checkpoint_handle_candidates(self.content_digest):
            raise ValueError("checkpointId must derive from contentDigest")
        return self
