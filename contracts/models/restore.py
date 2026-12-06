from enum import StrEnum
from typing import Literal

from pydantic import Field, model_validator

from contracts.models.base import (
    JSON_SAFE_INT_MAX,
    ContentRecord,
    ContractModel,
    OpaqueId,
    Sha256Hex,
    UtcDateTime,
)
from contracts.models.checkpoint import CheckpointKind, CheckpointRef


class RestoreMode(StrEnum):
    LATEST = "LATEST"
    CHECKPOINT = "CHECKPOINT"
    BRANCH = "BRANCH"
    CHAT = "CHAT"


class RestoreDestination(StrEnum):
    SAME_WORLD = "SAME_WORLD"
    NEW_WORLD = "NEW_WORLD"


class RestoreCommand(ContentRecord):
    world_id: OpaqueId
    run_id: OpaqueId
    mode: RestoreMode = Field(strict=False)
    checkpoint_digest: Sha256Hex | None = None
    branch_id: OpaqueId | None = None
    requested_at: UtcDateTime
    idempotency_key: OpaqueId

    @model_validator(mode="after")
    def unambiguous_target(self):
        if self.mode == RestoreMode.LATEST and (
            self.checkpoint_digest is not None or self.branch_id is not None
        ):
            raise ValueError("LATEST restore does not accept a checkpoint or branch target")
        if self.mode == RestoreMode.CHECKPOINT and (
            self.checkpoint_digest is None or self.branch_id is not None
        ):
            raise ValueError("CHECKPOINT restore requires only checkpointDigest")
        if self.mode == RestoreMode.BRANCH and (
            self.branch_id is None or self.checkpoint_digest is not None
        ):
            raise ValueError("BRANCH restore requires only branchId")
        if self.mode == RestoreMode.CHAT and self.branch_id is not None:
            raise ValueError("CHAT restore accepts an optional checkpointDigest, not branchId")
        return self


def restore_destination(command: RestoreCommand) -> RestoreDestination:
    if command.mode == RestoreMode.LATEST:
        return RestoreDestination.SAME_WORLD
    if command.mode == RestoreMode.CHAT:
        raise ValueError("CHAT_RULE_UNSETTLED")
    return RestoreDestination.NEW_WORLD


class RestorePlan(ContractModel):
    command: RestoreCommand
    pre_restore_checkpoint: CheckpointRef
    destination: RestoreDestination = Field(strict=False)
    target_world_id: OpaqueId
    target_run_id: OpaqueId
    target_branch_id: OpaqueId
    source_world_epoch: int = Field(ge=0, le=JSON_SAFE_INT_MAX)
    target_world_epoch: int = Field(ge=1, le=JSON_SAFE_INT_MAX)
    history_preserved: Literal[True]
    live_grants_carried_forward: bool

    @model_validator(mode="after")
    def safe_restore_transition(self):
        if self.pre_restore_checkpoint.kind != CheckpointKind.PRE_RESTORE:
            raise ValueError("A PRE_RESTORE checkpoint is required before every restore")
        if (
            self.pre_restore_checkpoint.world_id != self.command.world_id
            or self.pre_restore_checkpoint.run_id != self.command.run_id
        ):
            raise ValueError("The PRE_RESTORE checkpoint must belong to the source world and run")
        if self.destination != restore_destination(self.command):
            raise ValueError("Restore destination does not match the command mode")
        if self.destination == RestoreDestination.SAME_WORLD:
            expected = (
                self.pre_restore_checkpoint.world_id,
                self.pre_restore_checkpoint.run_id,
                self.pre_restore_checkpoint.branch_id,
            )
            actual = (self.target_world_id, self.target_run_id, self.target_branch_id)
            if actual != expected:
                raise ValueError("LATEST restore must continue the same world, run, and branch")
            if not self.live_grants_carried_forward:
                raise ValueError(
                    "Same-world restore must carry forward the live authorisation head"
                )
            if self.target_world_epoch != self.source_world_epoch + 1:
                raise ValueError("LATEST restore requires targetWorldEpoch=currentEpoch+1")
        else:
            if (
                self.target_world_id == self.command.world_id
                or self.target_run_id == self.command.run_id
                or self.target_branch_id == self.pre_restore_checkpoint.branch_id
                or (
                    self.command.mode == RestoreMode.BRANCH
                    and self.target_branch_id == self.command.branch_id
                )
            ):
                raise ValueError("Historical restores require new IDs")
            if self.target_world_epoch != 1:
                raise ValueError("Historical restores start at world epoch 1")
            if self.live_grants_carried_forward:
                raise ValueError("Historical restores cannot copy live grants")
        return self


def plan_restore(
    command: RestoreCommand,
    *,
    pre_restore_checkpoint: CheckpointRef,
    target_world_id: str,
    target_run_id: str,
    target_branch_id: str,
    source_world_epoch: int,
) -> RestorePlan:
    destination = restore_destination(command)
    if destination == RestoreDestination.SAME_WORLD and source_world_epoch >= JSON_SAFE_INT_MAX:
        raise ValueError("World epoch overflow")
    target_world_epoch = (
        source_world_epoch + 1 if destination == RestoreDestination.SAME_WORLD else 1
    )
    return RestorePlan.model_validate(
        {
            "command": command,
            "preRestoreCheckpoint": pre_restore_checkpoint,
            "destination": destination,
            "targetWorldId": target_world_id,
            "targetRunId": target_run_id,
            "targetBranchId": target_branch_id,
            "sourceWorldEpoch": source_world_epoch,
            "targetWorldEpoch": target_world_epoch,
            "historyPreserved": True,
            "liveGrantsCarriedForward": command.mode == RestoreMode.LATEST,
        }
    )
