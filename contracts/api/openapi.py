from contracts._version import CONTRACT_VERSION
from contracts.models.registry import CONTRACT_MODELS
from contracts.validation.schemas import schema_for_model


def _escape_pointer_segment(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _component_schema(name: str) -> dict[str, object]:
    schema = schema_for_model(name)
    local_defs = f"#/components/schemas/{_escape_pointer_segment(name)}/$defs/"

    def localise(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "$ref" and isinstance(value, str) and value.startswith("#/$defs/"):
                    node[key] = local_defs + value.removeprefix("#/$defs/")
                elif key == "mapping" and isinstance(value, dict):
                    for tag, reference in value.items():
                        if isinstance(reference, str) and reference.startswith("#/$defs/"):
                            value[tag] = local_defs + reference.removeprefix("#/$defs/")
                else:
                    localise(value)
        elif isinstance(node, list):
            for value in node:
                localise(value)

    localise(schema)
    return schema


def build_openapi_document() -> dict[str, object]:
    """Compose shared schemas without owning any later module's endpoints."""
    return {
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {
            "title": "Collatral Dynamics Contracts",
            "version": CONTRACT_VERSION,
        },
        "paths": {},
        "components": {
            "schemas": {name: _component_schema(name) for name in CONTRACT_MODELS},
        },
    }
