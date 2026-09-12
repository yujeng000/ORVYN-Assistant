"""Metadata-only memory audit events."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from interfaces.security import AuthorizationDecision


class MemoryAuditStatus(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    NOT_FOUND = "not_found"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class MemoryAuditEvent:
    timestamp: datetime
    request_id: str
    principal_id: str
    action: str
    memory_id: str | None
    decision: AuthorizationDecision
    status: MemoryAuditStatus
    reason: str


class MemoryAuditSink(Protocol):
    def record(self, event: MemoryAuditEvent) -> None:
        ...


class InMemoryMemoryAuditSink:
    def __init__(self) -> None:
        self._events: list[MemoryAuditEvent] = []

    def record(self, event: MemoryAuditEvent) -> None:
        self._events.append(event)

    @property
    def events(self) -> tuple[MemoryAuditEvent, ...]:
        return tuple(self._events)
