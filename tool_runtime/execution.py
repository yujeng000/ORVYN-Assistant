"""Controlled execution boundary for Tool Runtime."""

from typing import Protocol

from tool_runtime.contracts import (
    ToolContract,
    ToolExecutionMode,
    ToolValue,
)


class ToolExecutionError(Exception):
    """Base controlled tool execution failure."""


class ExecutionBoundaryError(ToolExecutionError):
    """Execution boundary rejected or failed execution."""


class ToolInputValidationError(ToolExecutionError):
    """A registered tool rejected semantically invalid input."""


class ToolHandler(Protocol):
    def execute(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        ...


class ToolExecutionBoundary(Protocol):
    @property
    def name(self) -> str:
        ...

    def execute(
        self,
        tool: ToolContract,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        ...


class InProcessTestExecutionBoundary:
    """PHASE 7 safe deterministic execution boundary.

    Only pre-registered handlers execute. No shell, subprocess,
    filesystem, network, Docker, or dynamic Python execution exists.
    """

    def __init__(self) -> None:
        self._handlers: dict[str, ToolHandler] = {}

    @property
    def name(self) -> str:
        return "in-process-test"

    def register_handler(
        self,
        tool_id: str,
        handler: ToolHandler,
    ) -> None:
        if tool_id in self._handlers:
            raise ValueError("tool handler already registered.")

        self._handlers[tool_id] = handler

    def execute(
        self,
        tool: ToolContract,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        if tool.execution_mode is not ToolExecutionMode.IN_PROCESS_TEST:
            raise ExecutionBoundaryError(
                "Unsupported execution mode."
            )

        handler = self._handlers.get(tool.tool_id)

        if handler is None:
            raise ExecutionBoundaryError(
                "No approved handler registered."
            )

        return handler.execute(inputs)
