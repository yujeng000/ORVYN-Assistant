"""Explicit Tool Registry and parameter schemas."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from agents.capabilities import CapabilityRisk
from agents.transport import AgentTransport
from interfaces.agent import AgentRequest, AgentResponse, ParameterValue


class ParameterKind(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    BOOLEAN = "boolean"


@dataclass(frozen=True, slots=True)
class ToolParameter:
    name: str
    kind: ParameterKind
    required: bool = True


class ToolHandler(Protocol):
    """Execution handler bound to one registered tool definition."""

    def execute(
        self,
        request: AgentRequest,
        transport: AgentTransport,
        *,
        timeout_seconds: float,
    ) -> AgentResponse:
        ...


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    version: str
    risk_level: CapabilityRisk
    required_capability: str
    parameters: tuple[ToolParameter, ...]
    handler: ToolHandler
    timeout_seconds: float
    approval_required: bool

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("tool name must not be empty.")
        if not self.version.strip():
            raise ValueError("tool version must not be empty.")
        if not self.required_capability.strip():
            raise ValueError("required capability must not be empty.")
        if self.timeout_seconds <= 0:
            raise ValueError("tool timeout must be greater than zero.")


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, tool: ToolDefinition) -> None:
        if tool.name in self._tools:
            raise ValueError("tool already registered.")
        self._tools[tool.name] = tool

    def get(self, name: str) -> ToolDefinition | None:
        return self._tools.get(name)

    def definitions(self) -> tuple[ToolDefinition, ...]:
        return tuple(self._tools[name] for name in sorted(self._tools))


def validate_parameters(
    tool: ToolDefinition,
    parameters: dict[str, ParameterValue],
) -> bool:
    schema = {parameter.name: parameter for parameter in tool.parameters}

    if set(parameters) - set(schema):
        return False

    for parameter in tool.parameters:
        if parameter.required and parameter.name not in parameters:
            return False

        if parameter.name not in parameters:
            continue

        value = parameters[parameter.name]

        if parameter.kind is ParameterKind.STRING:
            if not isinstance(value, str):
                return False
        elif parameter.kind is ParameterKind.INTEGER:
            if not isinstance(value, int) or isinstance(value, bool):
                return False
        elif parameter.kind is ParameterKind.BOOLEAN:
            if not isinstance(value, bool):
                return False
        else:
            return False

    return True


class TransportToolHandler:
    """Safe generic handler that only forwards a validated typed request."""

    def execute(
        self,
        request: AgentRequest,
        transport: AgentTransport,
        *,
        timeout_seconds: float,
    ) -> AgentResponse:
        return transport.send(
            request,
            timeout_seconds=timeout_seconds,
        )
