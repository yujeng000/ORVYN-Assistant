"""Metadata-only controlled tool registry."""

from tool_runtime.contracts import (
    ToolAvailability,
    ToolContract,
)


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolContract] = {}

    def register(self, tool: ToolContract) -> None:
        if tool.tool_id in self._tools:
            raise ValueError("tool_id already registered.")

        self._tools[tool.tool_id] = tool

    def unregister(self, tool_id: str) -> bool:
        return self._tools.pop(tool_id, None) is not None

    def get(self, tool_id: str) -> ToolContract | None:
        return self._tools.get(tool_id)

    def list_tools(self) -> tuple[ToolContract, ...]:
        return tuple(
            self._tools[tool_id]
            for tool_id in sorted(self._tools)
        )

    def is_enabled(self, tool_id: str) -> bool:
        tool = self.get(tool_id)

        return (
            tool is not None
            and tool.availability is ToolAvailability.ENABLED
        )
