"""Authentication boundary for Agent requests."""

from dataclasses import dataclass
from typing import Protocol

from agents.identity import AgentRecord
from interfaces.agent import AgentRequest


@dataclass(frozen=True, slots=True)
class AgentAuthenticationResult:
    authenticated: bool
    agent_id: str | None
    reason: str


class AgentAuthenticator(Protocol):
    """Authenticate an agent without exposing credentials to higher layers."""

    def authenticate(
        self,
        request: AgentRequest,
        record: AgentRecord,
    ) -> AgentAuthenticationResult:
        ...
