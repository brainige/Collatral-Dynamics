import re
from collections.abc import Iterable
from enum import StrEnum

from pydantic import Field, TypeAdapter, field_validator, model_validator

from contracts.models.base import (
    JSON_SAFE_INT_MAX,
    ContentRecord,
    ContractModel,
    ImmutableTuple,
    Int64String,
    MachineCode,
    NonEmptyImmutableTuple,
    NonEmptyText,
    OpaqueId,
    PrivacyClass,
    TrustSource,
    UtcDateTime,
    assert_derived_provenance,
)


class LifeStage(StrEnum):
    INFANT = "INFANT"
    CHILD = "CHILD"
    ADOLESCENT = "ADOLESCENT"
    ADULT = "ADULT"
    OLDER_ADULT = "OLDER_ADULT"


_opaque_id_adapter = TypeAdapter(OpaqueId)
_machine_code_adapter = TypeAdapter(MachineCode)


class LifeStatus(StrEnum):
    ALIVE = "ALIVE"
    DEAD = "DEAD"
    REMOVED_BY_USER = "REMOVED_BY_USER"


class MemoryType(StrEnum):
    EXPERIENCE = "EXPERIENCE"
    OBSERVATION = "OBSERVATION"
    SECRET = "SECRET"  # noqa: S105 - memory classification, not a credential
    RUMOUR = "RUMOUR"
    BELIEF = "BELIEF"
    FEELING = "FEELING"


class MemoryObjectKind(StrEnum):
    PERSON = "PERSON"
    PLACE = "PLACE"
    ITEM = "ITEM"
    ORGANISATION = "ORGANISATION"
    EVENT = "EVENT"
    OTHER = "OTHER"


class Mood(ContractModel):
    valence: int = Field(ge=-100, le=100)
    energy: int = Field(ge=0, le=100)


class InventoryItem(ContractModel):
    item_id: OpaqueId
    quantity: int = Field(ge=0, le=JSON_SAFE_INT_MAX)


class IdentityRevision(ContractModel):
    revision: int = Field(ge=0, le=JSON_SAFE_INT_MAX)
    traits_version: int = Field(ge=1, le=JSON_SAFE_INT_MAX)
    genetics_ref: OpaqueId
    recorded_at: UtcDateTime


class PersonState(ContentRecord):
    person_id: OpaqueId
    world_id: OpaqueId
    life_status: LifeStatus = Field(strict=False)
    birth_sim_time_us: Int64String
    death_sim_time_us: Int64String | None = None
    identity_version: int = Field(ge=1, le=JSON_SAFE_INT_MAX)
    genetics_ref: OpaqueId
    trait_set_ref: OpaqueId
    external_profile_ref: OpaqueId
    memory_pack_id: OpaqueId
    traits: dict[str, int]
    traits_version: int = Field(ge=1, le=JSON_SAFE_INT_MAX)
    mood: Mood
    relationships: dict[OpaqueId, int]
    life_stage: LifeStage = Field(strict=False)
    needs: dict[str, int]
    routine: ImmutableTuple[NonEmptyText]
    inventory: ImmutableTuple[InventoryItem]
    identity_history: NonEmptyImmutableTuple[IdentityRevision]

    @field_validator("traits")
    @classmethod
    def bounded_traits(cls, value: dict[str, int]) -> dict[str, int]:
        for name, trait in value.items():
            _machine_code_adapter.validate_python(name)
            if not 0 <= trait <= 100:
                raise ValueError("Trait values must be between 0 and 100")
        return value

    @field_validator("needs")
    @classmethod
    def bounded_needs(cls, value: dict[str, int]) -> dict[str, int]:
        for name, need in value.items():
            if re.fullmatch(r"[a-z][a-z0-9_]{0,99}", name) is None:
                raise ValueError("Need names must use lowercase snake-case identifiers")
            if not 0 <= need <= 100:
                raise ValueError("Need values must be between 0 and 100")
        return value

    @field_validator("relationships")
    @classmethod
    def bounded_relationships(cls, value: dict[OpaqueId, int]) -> dict[OpaqueId, int]:
        if any(not -100 <= score <= 100 for score in value.values()):
            raise ValueError("Relationship scores must be between -100 and 100")
        return value

    @field_validator("relationships")
    @classmethod
    def canonical_relationship_ids(cls, value):
        for person_id in value:
            _opaque_id_adapter.validate_python(person_id)
        return value

    @model_validator(mode="after")
    def consistent_identity(self):
        revisions = [entry.revision for entry in self.identity_history]
        if revisions != sorted(set(revisions)):
            raise ValueError("Identity history revisions must be strictly increasing")
        latest = self.identity_history[-1]
        if (
            latest.revision != self.revision
            or latest.traits_version != self.traits_version
            or latest.genetics_ref != self.genetics_ref
        ):
            raise ValueError("Identity history must end at the current revision")
        if self.life_status == LifeStatus.DEAD:
            if self.death_sim_time_us is None:
                raise ValueError("deathSimTimeUs is required for a dead person")
            if self.death_sim_time_us < self.birth_sim_time_us:
                raise ValueError("deathSimTimeUs cannot precede birthSimTimeUs")
        elif self.death_sim_time_us is not None:
            raise ValueError("deathSimTimeUs is valid only for a dead person")
        return self


class MemoryObjectRef(ContractModel):
    kind: MemoryObjectKind = Field(strict=False)
    reference_id: OpaqueId


class MemoryRecord(ContentRecord):
    memory_id: OpaqueId
    owner_person_id: OpaqueId
    world_id: OpaqueId
    source_experience_event_ids: ImmutableTuple[OpaqueId]
    source_information_event_ids: ImmutableTuple[OpaqueId]
    memory_type: MemoryType = Field(strict=False)
    content: NonEmptyText
    summary: NonEmptyText | None = None
    subject_person_ids: ImmutableTuple[OpaqueId]
    object_refs: ImmutableTuple[MemoryObjectRef]
    sensitivity: int = Field(ge=0, le=100)
    importance: int = Field(ge=0, le=100)
    formed_sim_time_us: Int64String
    last_recalled_sim_time_us: Int64String | None = None
    created_at: UtcDateTime

    @model_validator(mode="after")
    def valid_sources_and_recall(self):
        if not self.source_experience_event_ids and not self.source_information_event_ids:
            raise ValueError("Memory needs an experience or accepted-information source")
        if (
            self.last_recalled_sim_time_us is not None
            and self.last_recalled_sim_time_us < self.formed_sim_time_us
        ):
            raise ValueError("lastRecalledSimTimeUs cannot precede formedSimTimeUs")
        return self


def assert_unique_memory_packs(people: Iterable[PersonState]) -> None:
    owners: dict[str, str] = {}
    for person in people:
        previous_owner = owners.setdefault(person.memory_pack_id, person.person_id)
        if previous_owner != person.person_id:
            raise ValueError("A memoryPackId cannot be shared by different people")


def assert_memory_sources(
    memory: MemoryRecord,
    *,
    owner_experience_ids: set[str],
    accepted_information_event_ids: set[str],
    world_id: str,
    source_privacy: dict[str, PrivacyClass | str],
    source_trust: dict[str, TrustSource | str],
) -> None:
    """Resolve owner access and the privacy/trust of every source event."""
    if memory.world_id != world_id:
        raise ValueError("Memory belongs to a different world")
    missing_experiences = set(memory.source_experience_event_ids) - owner_experience_ids
    if missing_experiences:
        raise ValueError("Memory cannot cite another person's experience")
    missing_information = set(memory.source_information_event_ids) - accepted_information_event_ids
    if missing_information:
        raise ValueError("Memory cites information not accepted by its owner")
    assert_derived_provenance(
        privacy_class=memory.privacy_class,
        trust_source=memory.trust_source,
        source_privacy=source_privacy,
        source_trust=source_trust,
        source_ids=(*memory.source_experience_event_ids, *memory.source_information_event_ids),
    )


def can_access_memory(
    memory: MemoryRecord,
    person_id: str,
    _accepted_information_event_ids: set[str],
    *,
    world_id: str,
) -> bool:
    """Allow only the owner; accepted paths create separate recipient records."""
    return memory.world_id == world_id and memory.owner_person_id == person_id
