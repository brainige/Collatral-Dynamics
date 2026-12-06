"""Generate Pydantic's documented Draft 2020-12 schemas deterministically.

Source: https://docs.pydantic.dev/latest/concepts/json_schema/#generating-json-schema
"""

import json
from pathlib import Path

from contracts.models.registry import CONTRACT_MODELS
from contracts.validation.safe_json import safe_json_schema_definitions
from contracts.validation.semantics import semantic_constraints

CONTRACTS_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = CONTRACTS_ROOT / "schemas"
JSON_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"


def schema_filename(name: str) -> str:
    return f"{name}.schema.json"


def _resolve_safe_json_refs(value):
    if isinstance(value, list):
        for item in value:
            _resolve_safe_json_refs(item)
    elif isinstance(value, dict):
        marker = value.pop("x-safe-json-schema", None)
        if marker is not None:
            value["$ref"] = f"#/$defs/{marker}"
        for item in value.values():
            _resolve_safe_json_refs(item)
    return value


def schema_for_model(name: str) -> dict[str, object]:
    schema = CONTRACT_MODELS[name].json_schema(
        by_alias=True,
        mode="validation",
        ref_template="#/$defs/{model}",
    )
    _resolve_safe_json_refs(schema)
    schema["$schema"] = JSON_SCHEMA_DIALECT
    targets = [(name, schema)]
    targets.extend(schema.get("$defs", {}).items())
    for model_name, target in targets:
        constraints = semantic_constraints(model_name)
        if constraints:
            target["allOf"] = [*target.get("allOf", []), *constraints]
    rendered = json.dumps(schema)
    if any(marker in rendered for marker in ["SafeJson", "ProviderJson", "SafeChatContent"]):
        schema.setdefault("$defs", {}).update(safe_json_schema_definitions())
    return schema


def render_schema(name: str) -> str:
    return (
        json.dumps(
            schema_for_model(name),
            allow_nan=False,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )


def generate_schemas(directory: Path = SCHEMA_DIR) -> int:
    directory.mkdir(parents=True, exist_ok=True)
    for name in CONTRACT_MODELS:
        destination = directory / schema_filename(name)
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        temporary.write_text(render_schema(name), encoding="utf-8", newline="\n")
        temporary.replace(destination)
    return len(CONTRACT_MODELS)


def check_generated(directory: Path = SCHEMA_DIR) -> bool:
    expected_names = {schema_filename(name) for name in CONTRACT_MODELS}
    actual_names = {path.name for path in directory.glob("*.schema.json")}
    if actual_names != expected_names:
        return False
    return all(
        (directory / schema_filename(name)).read_text(encoding="utf-8") == render_schema(name)
        for name in CONTRACT_MODELS
    )
