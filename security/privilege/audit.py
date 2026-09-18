"""Metadata-only privileged action audit."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from agents.capabilities import CapabilityRisk


class PrivilegeAuditEventType(StrEnum):
    REQUESTED = "requested"
    POLICY_DENIED = "policy_denied"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    REVOKED = "revoked"
    EXECUTION_STARTED = "execution_started"
    EXECUTION_SUCCEEDED = "execution_succeeded"
    EXECUTION_FAILED = "execution_failed"
    CANCELLATION_REQUESTED = "cancellation_requested"


@dataclass(frozen=True, slots=True)
class PrivilegeAuditEvent:
    timestamp: datetime
    event_type: PrivilegeAuditEventType
    request_id: str
    actor_id: str
    controller_id: str
    agent_id: str
    tool_id: str
    capability: str
    target: str
    risk_level: CapabilityRisk
    request_fingerprint: str
    reason: str
    approval_id: str | None = None


class PrivilegeAuditSink(Protocol):
    def record(
        self,
        event: PrivilegeAuditEvent,
    ) -> None:
        ...


class InMemoryPrivilegeAuditSink:
    def __init__(self) -> None:
        self._events: list[PrivilegeAuditEvent] = []

    def record(
        self,
        event: PrivilegeAuditEvent,
    ) -> None:
        self._events.append(event)

    @property
    def events(
        self,
    ) -> tuple[PrivilegeAuditEvent, ...]:
        return tuple(self._events)
