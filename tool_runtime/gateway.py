"""Single controlled entry point for tool execution."""

from tool_runtime.contracts import ToolResult
from tool_runtime.manager import ToolManager


class ToolGateway:
    def __init__(self, manager: ToolManager) -> None:
        self._manager = manager

    def submit(self, request: object) -> ToolResult:
        return self._manager.execute(request)
