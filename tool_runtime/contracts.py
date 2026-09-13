"""Typed contracts for controlled ORVYN tool execution."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from agents.capabilities import CapabilityRisk
from interfaces.security import PermissionLevel, RequestIdentity

type ToolScalar = str | int | float | bool | None


class ToolFieldKind(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    FLOAT = "float"
    BOOLEAN = "boolean"


class ToolExecutionMode(StrEnum):
    IN_PROCESS_TEST = "in_process_test"
    SAFE_IN_PROCESS = "safe_in_process"
    ISOLATED_PROCESS = "isolated_process"
    CONTAINER = "container"
    REMOTE_AGENT = "remote_agent"


class ToolAvailability(StrEnum):
    ENABLED = "enabled"
    DISABLED = "disabled"


class ToolResultStatus(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    NOT_FOUND = "not_found"
    INVALID_REQUEST = "invalid_request"
    DISABLED = "disabled"
    ERROR = "error"
    BOUNDARY_ERROR = "boundary_error"


class ToolErrorCode(StrEnum):
    INVALID_REQUEST = "INVALID_REQUEST"
    UNKNOWN_TOOL = "UNKNOWN_TOOL"
    UNKNOWN_CALLER = "UNKNOWN_CALLER"
    UNKNOWN_CAPABILITY = "UNKNOWN_CAPABILITY"
    CAPABILITY_DENIED = "CAPABILITY_DENIED"
    AUTHORIZATION_DENIED = "AUTHORIZATION_DENIED"
    TOOL_DISABLED = "TOOL_DISABLED"
    EXECUTION_FAILED = "EXECUTION_FAILED"
    BOUNDARY_FAILED = "BOUNDARY_FAILED"
    INVALID_OUTPUT = "INVALID_OUTPUT"


@dataclass(frozen=True, slots=True)
class ToolFieldSpec:
    name: str
    kind: ToolFieldKind
    required: bool = True

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("tool field name must not be empty.")


@dataclass(frozen=True, slots=True)
class ToolValue:
    name: str
    value: ToolScalar

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("tool value name must not be empty.")


@dataclass(frozen=True, slots=True)
class ToolContract:
    tool_id: str
    name: str
    version: str
    description: str
    capability: str
    input_schema: tuple[ToolFieldSpec, ...]
    output_schema: tuple[ToolFieldSpec, ...]
    risk_level: CapabilityRisk
    execution_mode: ToolExecutionMode
    required_permission: PermissionLevel
    approval_required: bool
    timeout_ms: int
    availability: ToolAvailability = ToolAvailability.ENABLED

    def __post_init__(self) -> None:
        for field_name, value in (
            ("tool_id", self.tool_id),
            ("name", self.name),
            ("version", self.version),
            ("description", self.description),
            ("capability", self.capability),
        ):
            if not value.strip():
                raise ValueError(f"{field_name} must not be empty.")

        if self.timeout_ms <= 0:
            raise ValueError("timeout_ms must be positive.")

        self._validate_schema(self.input_schema, "input")
        self._validate_schema(self.output_schema, "output")

    @staticmethod
    def _validate_schema(
        schema: tuple[ToolFieldSpec, ...],
        schema_name: str,
    ) -> None:
        names = [field.name for field in schema]

        if len(names) != len(set(names)):
            raise ValueError(
                f"duplicate fields in {schema_name} schema."
            )


@dataclass(frozen=True, slots=True)
class ToolRequest:
    protocol_version: str
    request_id: str
    caller: RequestIdentity
    tool_id: str
    timestamp: datetime
    inputs: tuple[ToolValue, ...] = ()
    approval_id: str | None = None

    def __post_init__(self) -> None:
        for field_name, value in (
            ("protocol_version", self.protocol_version),
            ("request_id", self.request_id),
            ("tool_id", self.tool_id),
        ):
            if not value.strip():
                raise ValueError(f"{field_name} must not be empty.")

        if self.timestamp.tzinfo is None:
            raise ValueError("tool request timestamp must be timezone-aware.")

        names = [item.name for item in self.inputs]

        if len(names) != len(set(names)):
            raise ValueError("duplicate tool input fields.")


@dataclass(frozen=True, slots=True)
class ToolExecutionMetadata:
    execution_mode: ToolExecutionMode
    boundary: str


@dataclass(frozen=True, slots=True)
class ToolResult:
    protocol_version: str
    request_id: str
    tool_id: str
    status: ToolResultStatus
    timestamp: datetime
    output: tuple[ToolValue, ...] = ()
    error_code: ToolErrorCode | None = None
    error_message: str | None = None
    execution: ToolExecutionMetadata | None = None
