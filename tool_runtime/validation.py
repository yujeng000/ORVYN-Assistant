"""Strict Tool Runtime input/output validation."""

from tool_runtime.contracts import (
    ToolContract,
    ToolFieldKind,
    ToolFieldSpec,
    ToolValue,
)


def validate_values(
    schema: tuple[ToolFieldSpec, ...],
    values: tuple[ToolValue, ...],
    *,
    max_chars: int,
) -> str | None:
    if max_chars <= 0:
        return "Invalid payload size configuration."

    value_map = {item.name: item.value for item in values}
    schema_map = {field.name: field for field in schema}

    if len(value_map) != len(values):
        return "Duplicate fields are not allowed."

    unknown = set(value_map) - set(schema_map)

    if unknown:
        return "Unknown fields are not allowed."

    for field in schema:
        if field.required and field.name not in value_map:
            return f"Required field missing: {field.name}."

        if field.name not in value_map:
            continue

        if not _matches_kind(
            value_map[field.name],
            field.kind,
        ):
            return f"Invalid type for field: {field.name}."

    size = sum(
        len(item.name) + len(str(item.value))
        for item in values
    )

    if size > max_chars:
        return "Payload exceeds configured size limit."

    return None


def validate_input(
    tool: ToolContract,
    values: tuple[ToolValue, ...],
    *,
    max_chars: int,
) -> str | None:
    return validate_values(
        tool.input_schema,
        values,
        max_chars=max_chars,
    )


def validate_output(
    tool: ToolContract,
    values: tuple[ToolValue, ...],
    *,
    max_chars: int,
) -> str | None:
    return validate_values(
        tool.output_schema,
        values,
        max_chars=max_chars,
    )


def _matches_kind(
    value: object,
    kind: ToolFieldKind,
) -> bool:
    if kind is ToolFieldKind.STRING:
        return isinstance(value, str)

    if kind is ToolFieldKind.INTEGER:
        return isinstance(value, int) and not isinstance(value, bool)

    if kind is ToolFieldKind.FLOAT:
        return isinstance(value, float)

    if kind is ToolFieldKind.BOOLEAN:
        return isinstance(value, bool)

    return False
