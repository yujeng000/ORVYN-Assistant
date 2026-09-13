"""Metadata-only Home Server and Remote Agent audit."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol


class HomeServerAuditEventType(StrEnum):
    AGENT_DISCOVERED = "agent_discovered"
    AGENT_PAIRING_REQUESTED = "agent_pairing_requested"
    AGENT_AUTHORIZED = "agent_authorized"
    AGENT_REVOKED = "agent_revoked"
    AGENT_CONNECTED = "agent_connected"
    AGENT_DISCONNECTED = "agent_disconnected"
    REMOTE_REQUESTED = "remote_requested"
    REMOTE_DENIED = "remote_denied"
    REMOTE_STARTED = "remote_started"
    REMOTE_SUCCEEDED = "remote_succeeded"
    REMOTE_FAILED = "remote_failed"
    REMOTE_TIMEOUT = "remote_timeout"


@dataclass(frozen=True, slots=True)
class HomeServerAuditEvent:
    timestamp: datetime
    event_type: HomeServerAuditEventType
    agent_id: str
    reason: str
    request_id: str | None = None
    controller_id: str | None = None
    tool_id: str | None = None


class HomeServerAuditSink(Protocol):
    def record(
        self,
        event: HomeServerAuditEvent,
    ) -> None:
        ...


class InMemoryHomeServerAuditSink:
    def __init__(self) -> None:
        self._events: list[HomeServerAuditEvent] = []

    def record(
        self,
        event: HomeServerAuditEvent,
    ) -> None:
        self._events.append(event)

    @property
    def events(
        self,
    ) -> tuple[HomeServerAuditEvent, ...]:
        return tuple(self._events)
