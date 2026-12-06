from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from contracts._version import CONTRACT_VERSION, SCHEMA_VERSION
from contracts.models.base import (
    JSON_SAFE_INT_MAX,
    ContractModel,
    OpaqueId,
    VersionedRecord,
)
from contracts.models.checkpoint import CheckpointKind, CheckpointRef


def population_ceiling(base_population: int) -> int:
    if isinstance(base_population, bool) or not isinstance(base_population, int):
        raise TypeError("Base population must be an integer")
    if base_population < 1:
        raise ValueError("Base population must be at least one")
    if base_population > JSON_SAFE_INT_MAX - 20:
        raise ValueError("Population ceiling must stay within the JSON safe integer range")
    if base_population <= 50:
        allowance = 5
    elif base_population <= 100:
        allowance = 10
    else:
        allowance = 20
    return base_population + allowance


class PopulationConfig(VersionedRecord):
    base_population: int = Field(ge=1, le=JSON_SAFE_INT_MAX - 20)
    birth_allowance: int = Field(ge=5, le=20)
    ceiling: int = Field(ge=6, le=JSON_SAFE_INT_MAX)

    @model_validator(mode="after")
    def exact_formula(self):
        allowance = self.ceiling - self.base_population
        if self.base_population < 1 or self.birth_allowance < 0:
            raise ValueError("Population values are outside their permitted range")
        if self.birth_allowance != allowance or self.ceiling != population_ceiling(
            self.base_population
        ):
            raise ValueError("Population ceiling must follow the approved formula exactly")
        return self

    @classmethod
    def for_base(
        cls, base_population: int, *, record_id: str, revision: int = 0
    ) -> PopulationConfig:
        ceiling = population_ceiling(base_population)
        return cls.model_validate(
            {
                "schemaVersion": SCHEMA_VERSION,
                "contractVersion": CONTRACT_VERSION,
                "id": record_id,
                "revision": revision,
                "basePopulation": base_population,
                "birthAllowance": ceiling - base_population,
                "ceiling": ceiling,
            }
        )

    def with_base(self, new_base: int, *, living_population: int) -> PopulationConfig:
        if living_population < 0:
            raise ValueError("Living population cannot be negative")
        ceiling = population_ceiling(new_base)
        if ceiling < living_population:
            raise ValueError("New population ceiling cannot be below the living population")
        return PopulationConfig.for_base(
            new_base,
            record_id=self.id,
            revision=self.revision + 1,
        )

    def change_base(
        self,
        new_base: int,
        *,
        living_population: int,
        expected_revision: int,
        world_id: str,
        run_id: str,
        pre_change_checkpoint: CheckpointRef,
    ) -> PopulationBaseTransition:
        if expected_revision != self.revision:
            raise ValueError("REVISION_CONFLICT")
        if pre_change_checkpoint.kind != CheckpointKind.PRE_CHANGE:
            raise ValueError("A PRE_CHANGE checkpoint is required for a population-base change")
        if pre_change_checkpoint.world_id != world_id or pre_change_checkpoint.run_id != run_id:
            raise ValueError("The PRE_CHANGE checkpoint belongs to a different world or run")
        changed = self.with_base(new_base, living_population=living_population)
        event = PopulationBaseChanged.model_validate(
            {
                "oldBasePopulation": self.base_population,
                "newBasePopulation": changed.base_population,
                "newBirthAllowance": changed.birth_allowance,
                "newCeiling": changed.ceiling,
            }
        )
        return PopulationBaseTransition.model_validate(
            {
                "config": changed,
                "event": event,
                "worldId": world_id,
                "runId": run_id,
                "preChangeCheckpoint": pre_change_checkpoint,
                "historyPreserved": True,
            }
        )


class PopulationBaseChanged(ContractModel):
    old_base_population: int = Field(ge=1, le=JSON_SAFE_INT_MAX - 20)
    new_base_population: int = Field(ge=1, le=JSON_SAFE_INT_MAX - 20)
    new_birth_allowance: int = Field(ge=5, le=20)
    new_ceiling: int = Field(ge=6, le=JSON_SAFE_INT_MAX)

    @model_validator(mode="after")
    def exact_new_formula(self):
        if self.old_base_population < 1:
            raise ValueError("Old base population must be at least one")
        ceiling = population_ceiling(self.new_base_population)
        if self.new_ceiling != ceiling or self.new_birth_allowance != (
            ceiling - self.new_base_population
        ):
            raise ValueError("PopulationBaseChanged must use the approved formula")
        return self


class PopulationBaseTransition(ContractModel):
    config: PopulationConfig
    event: PopulationBaseChanged
    world_id: OpaqueId
    run_id: OpaqueId
    pre_change_checkpoint: CheckpointRef
    history_preserved: Literal[True]

    @model_validator(mode="after")
    def valid_checkpoint(self):
        if self.pre_change_checkpoint.kind != CheckpointKind.PRE_CHANGE:
            raise ValueError("A PRE_CHANGE checkpoint is required for a population-base change")
        if (
            self.pre_change_checkpoint.world_id != self.world_id
            or self.pre_change_checkpoint.run_id != self.run_id
        ):
            raise ValueError("The PRE_CHANGE checkpoint belongs to a different world or run")
        return self


def apply_population_delta(
    config: PopulationConfig,
    *,
    living_population: int,
    delta: int,
) -> int:
    if any(
        isinstance(value, bool) or not isinstance(value, int)
        for value in (living_population, delta)
    ):
        raise TypeError("Living population and delta must be integers")
    if living_population < 0:
        raise ValueError("Living population cannot be negative")
    changed = living_population + delta
    if changed < 0:
        raise ValueError("Living population cannot become negative")
    if changed > config.ceiling:
        raise ValueError("POPULATION_CEILING")
    return changed
