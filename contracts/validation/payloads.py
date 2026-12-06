"""Bind versioned event and tool payloads to application-authored schemas."""

from pydantic import TypeAdapter

from contracts.models.base import ContractModel
from contracts.models.events import WorldEvent
from contracts.models.tools import ToolCall


class PayloadRegistry:
    def __init__(self) -> None:
        self._events: dict[tuple[str, int], TypeAdapter] = {}
        self._tools: dict[tuple[str, int], TypeAdapter] = {}

    @staticmethod
    def _adapter(model: type[ContractModel]) -> TypeAdapter:
        if not isinstance(model, type) or not issubclass(model, ContractModel):
            raise TypeError("Payload schemas must inherit ContractModel")
        if model.model_config.get("extra") != "forbid":
            raise ValueError("Payload schemas must forbid unknown fields")
        return TypeAdapter(model)

    def register_event(self, event_type: str, version: int, model: type[ContractModel]) -> None:
        key = (event_type, version)
        if key in self._events:
            raise ValueError(f"Event schema is already registered: {event_type} v{version}")
        self._events[key] = self._adapter(model)

    def register_tool(self, tool_name: str, version: int, model: type[ContractModel]) -> None:
        key = (tool_name, version)
        if key in self._tools:
            raise ValueError(f"Tool schema is already registered: {tool_name} v{version}")
        self._tools[key] = self._adapter(model)

    def validate_event(self, event: WorldEvent) -> ContractModel:
        key = (event.event_type, event.payload.version)
        adapter = self._events.get(key)
        if adapter is None:
            raise ValueError("EVENT_VERSION_UNSUPPORTED")
        return adapter.validate_python(event.payload.data)

    def validate_tool_call(self, call: ToolCall) -> ContractModel:
        key = (call.tool_name, call.arguments.version)
        adapter = self._tools.get(key)
        if adapter is None:
            if any(tool_name == call.tool_name for tool_name, _ in self._tools):
                raise ValueError("TOOL_VERSION_UNSUPPORTED")
            raise ValueError("TOOL_NOT_FOUND")
        return adapter.validate_python(call.arguments.data)
