"""Sandbox execution contract.

PHASE 4 provides the boundary only. No host OS executor is implemented.
"""

from typing import Protocol

from agents.transport import AgentTransport
from interfaces.agent import AgentRequest, AgentResponse
from tools.registry import ToolDefinition


class SandboxBoundary(Protocol):
    def execute(
        self,
        tool: ToolDefinition,
        request: AgentRequest,
        transport: AgentTransport,
    ) -> AgentResponse:
        ...
