"""Deterministic PHASE 4 test sandbox."""

from agents.transport import AgentTransport
from interfaces.agent import AgentRequest, AgentResponse
from tools.registry import ToolDefinition


class DeterministicTestSandbox:
    """Calls only the pre-registered Tool handler."""

    def execute(
        self,
        tool: ToolDefinition,
        request: AgentRequest,
        transport: AgentTransport,
    ) -> AgentResponse:
        return tool.handler.execute(
            request,
            transport,
            timeout_seconds=tool.timeout_seconds,
        )
