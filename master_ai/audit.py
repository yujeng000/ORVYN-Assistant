"""Metadata-only audit for PHASE 14 Master AI."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from interfaces.master_ai import MasterAIMode, MasterAIStatus


class MasterAIAuditEventType(StrEnum):
    RECEIVED = "received"
    PLANNED = "planned"
    TASK_COMPLETED = "task_completed"
    TASK_FAILED = "task_failed"
    WAITING_APPROVAL = "waiting_approval"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class MasterAIAuditEvent:
    timestamp: datetime
    event_type: MasterAIAuditEventType
    request_id: str
    controller_id: str
    mode: MasterAIMode
    status: MasterAIStatus
    plan_id: str | None = None
    task_id: str | None = None
    provider_id: str | None = None
    error_code: str | None = None

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError(
                "Master AI audit timestamp must be timezone-aware."
            )

        for name, value in (
            ("request_id", self.request_id),
            ("controller_id", self.controller_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a normalized non-empty string."
                )


class MasterAIAuditSink(Protocol):
    def record(
        self,
        event: MasterAIAuditEvent,
    ) -> None:
        ...


class InMemoryMasterAIAuditSink:
    def __init__(self) -> None:
        self._events: list[MasterAIAuditEvent] = []

    def record(
        self,
        event: MasterAIAuditEvent,
    ) -> None:
        self._events.append(event)

    def events(self) -> tuple[MasterAIAuditEvent, ...]:
        return tuple(self._events)
