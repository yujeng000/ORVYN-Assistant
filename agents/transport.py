"""Transport abstraction for future local/VPN/remote Agent links."""

from typing import Protocol

from interfaces.agent import AgentRequest, AgentResponse


class AgentTransportError(Exception):
    """Base transport failure."""


class AgentTimeoutError(AgentTransportError):
    """Transport operation exceeded its timeout."""


class AgentDisconnectedError(AgentTransportError):
    """Agent became unavailable during execution."""


class AgentTransport(Protocol):
    """Transport contract without requiring a VPS or public listener."""

    def send(
        self,
        request: AgentRequest,
        *,
        timeout_seconds: float,
    ) -> AgentResponse:
        ...
