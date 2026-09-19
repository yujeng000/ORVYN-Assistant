"""Immutable target binding for controlled PHASE 12 PC actions."""

from safe_tools.catalog import (
    APP_LAUNCH,
    BROWSER_OPEN_URL,
)
from tool_runtime.contracts import ToolValue

_CONTROLLED_TARGET_FIELDS: dict[str, str] = {
    BROWSER_OPEN_URL: "url",
    APP_LAUNCH: "application_id",
}


def is_controlled_pc_action(tool_id: str) -> bool:
    """Return whether the tool requires PHASE 12 target binding."""
    return tool_id in _CONTROLLED_TARGET_FIELDS


def validate_controlled_target(
    *,
    tool_id: str,
    target: str,
    payload: tuple[ToolValue, ...],
) -> bool:
    """Fail closed unless target exactly matches its typed payload field."""
    field_name = _CONTROLLED_TARGET_FIELDS.get(tool_id)

    if field_name is None:
        return False

    matches = tuple(
        item.value
        for item in payload
        if item.name == field_name
    )

    if len(matches) != 1:
        return False

    value = matches[0]

    return (
        isinstance(value, str)
        and value == target
    )
