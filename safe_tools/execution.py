"""Safe in-process execution boundary for PHASE 8 tools."""

from tool_runtime.contracts import (
    ToolContract,
    ToolExecutionMode,
    ToolValue,
)
from tool_runtime.execution import (
    ExecutionBoundaryError,
    ToolHandler,
)


class SafeInProcessExecutionBoundary:
    """Executes only explicitly registered low-risk handlers."""

    def __init__(self) -> None:
        self._handlers: dict[str, ToolHandler] = {}

    @property
    def name(self) -> str:
        return "safe-in-process"

    def register_handler(
        self,
        tool_id: str,
        handler: ToolHandler,
    ) -> None:
        if tool_id in self._handlers:
            raise ValueError("safe tool handler already registered.")

        self._handlers[tool_id] = handler

    def execute(
        self,
        tool: ToolContract,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        if tool.execution_mode is not ToolExecutionMode.SAFE_IN_PROCESS:
            raise ExecutionBoundaryError(
                "Unsupported safe execution mode."
            )

        handler = self._handlers.get(tool.tool_id)

        if handler is None:
            raise ExecutionBoundaryError(
                "No approved safe handler registered."
            )

        return handler.execute(inputs)
