import json
from pathlib import Path
from typing import cast

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema import ValidationError as JsonSchemaValidationError
from pydantic import ValidationError as PydanticValidationError

from contracts.models.registry import CONTRACT_MODELS
from contracts.validation.schemas import SCHEMA_DIR, schema_filename

CONTRACTS_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES_DIR = CONTRACTS_ROOT / "examples"


def _read_json(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def _rejects(adapter, validator: Draft202012Validator, payload: object) -> bool:
    try:
        adapter.validate_python(payload)
    except PydanticValidationError:
        pass
    else:
        return False
    try:
        validator.validate(payload)
    except JsonSchemaValidationError:
        return True
    return False


def check_examples(
    examples_dir: Path = EXAMPLES_DIR,
    schema_dir: Path = SCHEMA_DIR,
) -> int:
    checked = 0
    for name, adapter in CONTRACT_MODELS.items():
        valid = _read_json(examples_dir / "valid" / f"{name}.json")
        invalid = _read_json(examples_dir / "invalid" / f"{name}.json")
        schema = cast(dict[str, object], _read_json(schema_dir / schema_filename(name)))
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        adapter.validate_python(valid)
        validator.validate(valid)
        if not _rejects(adapter, validator, invalid):
            raise ValueError(f"Invalid example was accepted for {name}")
        checked += 2
    return checked


def main() -> None:
    count = check_examples()
    print(f"Validated {count} valid and invalid contract examples.")


if __name__ == "__main__":
    main()
