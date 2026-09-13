"""Explicit API-to-tool dispatch boundary."""

from dataclasses import dataclass
from typing import Protocol

from controller_api.contracts import ApiParameter, ApiPayload


class ApiToolHandler(Protocol):
    def execute(
        self,
        payload: ApiPayload,
    ) -> tuple[ApiParameter, ...]:
        ...


@dataclass(frozen=True, slots=True)
class ApiToolDefinition:
    action: str
    handler: ApiToolHandler

    def __post_init__(self) -> None:
        if not self.action.strip():
            raise ValueError("tool action must not be empty.")


class ApiToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ApiToolDefinition] = {}

    def register(self, tool: ApiToolDefinition) -> None:
        if tool.action in self._tools:
            raise ValueError("API tool already registered.")

        self._tools[tool.action] = tool

    def get(self, action: str) -> ApiToolDefinition | None:
        return self._tools.get(action)
