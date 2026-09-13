"""Metadata-only audit events for controlled tool execution."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol


class ToolAuditEventType(StrEnum):
    TOOL_REQUESTED = "tool_requested"
    TOOL_VALIDATION_FAILED = "tool_validation_failed"
    TOOL_NOT_FOUND = "tool_not_found"
    TOOL_PERMISSION_DENIED = "tool_permission_denied"
    TOOL_POLICY_DENIED = "tool_policy_denied"
    TOOL_EXECUTION_STARTED = "tool_execution_started"
    TOOL_EXECUTION_SUCCEEDED = "tool_execution_succeeded"
    TOOL_EXECUTION_FAILED = "tool_execution_failed"


@dataclass(frozen=True, slots=True)
class ToolAuditEvent:
    timestamp: datetime
    event_type: ToolAuditEventType
    request_id: str
    caller_id: str
    tool_id: str
    reason: str


class ToolAuditSink(Protocol):
    def record(self, event: ToolAuditEvent) -> None:
        ...


class InMemoryToolAuditSink:
    def __init__(self) -> None:
        self._events: list[ToolAuditEvent] = []

    def record(self, event: ToolAuditEvent) -> None:
        self._events.append(event)

    @property
    def events(self) -> tuple[ToolAuditEvent, ...]:
        return tuple(self._events)
