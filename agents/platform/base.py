"""OS-neutral platform adapter contract."""

from typing import Protocol

from interfaces.agent import AgentRequest, AgentResponse


class PlatformAdapter(Protocol):
    """Future platform-specific execution adapter."""

    @property
    def platform_name(self) -> str:
        ...

    def execute(self, request: AgentRequest) -> AgentResponse:
        ...
