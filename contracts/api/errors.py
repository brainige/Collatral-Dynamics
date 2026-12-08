from pydantic import Field, field_validator, model_validator

from contracts.models.base import ContractModel, MachineCode, NonEmptyText
from contracts.models.common import JsonObject, validate_safe_json

_GENERIC_ERROR_MESSAGE = "The operation could not be completed."
_ERROR_MESSAGES = {"REPLAY_INCOMPLETE": "Exact replay is incomplete."}


def error_message_for_code(code: str) -> str:
    return _ERROR_MESSAGES.get(code, _GENERIC_ERROR_MESSAGE)


class ApiError(ContractModel):
    code: MachineCode
    message: NonEmptyText
    details: JsonObject = Field(default_factory=dict)

    @field_validator("details")
    @classmethod
    def sanitised_details(cls, value: JsonObject) -> JsonObject:
        validate_safe_json(value)
        return value

    @model_validator(mode="after")
    def fixed_safe_message(self):
        expected = error_message_for_code(self.code)
        if self.message != expected:
            raise ValueError("API error messages must use the fixed safe text for their code")
        return self


class ApiErrorResponse(ContractModel):
    error: ApiError
