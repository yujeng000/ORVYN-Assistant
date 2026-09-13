"""Bridge PHASE 8 typed safe tools into PHASE 4 Agent routing."""

from tool_runtime.contracts import (
    ToolContract,
    ToolFieldKind,
)
from tools.registry import (
    ParameterKind,
    ToolDefinition,
    ToolParameter,
    TransportToolHandler,
)


def bridge_safe_tool(
    contract: ToolContract,
) -> ToolDefinition:
    parameters = tuple(
        ToolParameter(
            name=field.name,
            kind=_parameter_kind(field.kind),
            required=field.required,
        )
        for field in contract.input_schema
    )

    return ToolDefinition(
        name=contract.tool_id,
        version=contract.version,
        risk_level=contract.risk_level,
        required_capability=contract.capability,
        parameters=parameters,
        handler=TransportToolHandler(),
        timeout_seconds=contract.timeout_ms / 1000,
        approval_required=contract.approval_required,
    )


def _parameter_kind(
    kind: ToolFieldKind,
) -> ParameterKind:
    if kind is ToolFieldKind.STRING:
        return ParameterKind.STRING

    if kind is ToolFieldKind.INTEGER:
        return ParameterKind.INTEGER

    if kind is ToolFieldKind.BOOLEAN:
        return ParameterKind.BOOLEAN

    raise ValueError(
        "Agent bridge does not support this field kind."
    )
