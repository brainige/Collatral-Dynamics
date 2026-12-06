from copy import deepcopy

from contracts._version import CONTRACT_VERSION
from contracts.models.registry import CONTRACT_MODELS


def migrate_payload(
    model_name: str,
    payload: dict[str, object],
    source_version: str,
    target_version: str,
) -> dict[str, object]:
    if source_version == target_version == CONTRACT_VERSION:
        CONTRACT_MODELS[model_name].validate_python(payload)
        return deepcopy(payload)
    raise ValueError(f"No migration path for {model_name}: {source_version} -> {target_version}")
