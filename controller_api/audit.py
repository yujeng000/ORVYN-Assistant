"""Metadata-only audit events for controller API security."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol


class ApiAuditEventType(StrEnum):
    AUTH_SUCCESS = "auth_success"
    AUTH_FAILURE = "auth_failure"
    SESSION_REVOKED = "session_revoked"
    REQUEST_ALLOWED = "request_allowed"
    REQUEST_DENIED = "request_denied"
    MALFORMED_REQUEST = "malformed_request"
    RATE_LIMITED = "rate_limited"
    WEBSOCKET_VIOLATION = "websocket_violation"
    INTERNAL_FAILURE = "internal_failure"


@dataclass(frozen=True, slots=True)
class ApiAuditEvent:
    timestamp: datetime
    event_type: ApiAuditEventType
    request_id: str | None
    client_id: str | None
    action: str | None
    reason: str


class ApiAuditSink(Protocol):
    def record(self, event: ApiAuditEvent) -> None:
        ...


class InMemoryApiAuditSink:
    def __init__(self) -> None:
        self._events: list[ApiAuditEvent] = []

    def record(self, event: ApiAuditEvent) -> None:
        self._events.append(event)

    @property
    def events(self) -> tuple[ApiAuditEvent, ...]:
        return tuple(self._events)
