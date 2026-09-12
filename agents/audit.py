"""Minimal Agent-layer audit events."""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from interfaces.agent import AgentResponseStatus
from interfaces.security import AuthorizationDecision


@dataclass(frozen=True, slots=True)
class AgentAuditEvent:
    timestamp: datetime
    request_id: str
    agent_id: str
    action: str
    decision: AuthorizationDecision
    result_status: AgentResponseStatus
    reason: str


class AgentAuditSink(Protocol):
    def record(self, event: AgentAuditEvent) -> None:
        ...


class InMemoryAgentAuditSink:
    def __init__(self) -> None:
        self._events: list[AgentAuditEvent] = []

    def record(self, event: AgentAuditEvent) -> None:
        self._events.append(event)

    @property
    def events(self) -> tuple[AgentAuditEvent, ...]:
        return tuple(self._events)
