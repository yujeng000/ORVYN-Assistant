"""Secret-safe audit contracts for PHASE 13 orchestration."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from interfaces.orchestration import AIRole, OrchestrationStatus
from interfaces.security import AuthorizationDecision


class OrchestrationFailureCode(StrEnum):
    POLICY_DENIED = "policy_denied"
    ROUTING_REJECTED = "routing_rejected"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    PROVIDER_TIMEOUT = "provider_timeout"
    PROVIDER_ERROR = "provider_error"
    INVALID_PROVIDER_RESULT = "invalid_provider_result"
    SECRET_REJECTED = "secret_rejected"


@dataclass(frozen=True, slots=True)
class OrchestrationAuditEvent:
    """Metadata-only event; provider output and secrets are never recorded."""

    timestamp: datetime
    task_id: str
    request_id: str
    provider_id: str | None
    role: AIRole
    parent_task_id: str | None
    child_task_id: str | None
    status: OrchestrationStatus
    authorization_decision: AuthorizationDecision
    failure_code: OrchestrationFailureCode | None = None

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError(
                "orchestration audit timestamp must be timezone-aware."
            )

        for name, value in (
            ("task_id", self.task_id),
            ("request_id", self.request_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.provider_id is not None and (
            not self.provider_id
            or self.provider_id != self.provider_id.strip()
        ):
            raise ValueError(
                "provider_id must be normalized when present."
            )


class OrchestrationAuditSink(Protocol):
    def record(
        self,
        event: OrchestrationAuditEvent,
    ) -> None:
        ...


class InMemoryOrchestrationAuditSink:
    """Test/local metadata audit collector."""

    def __init__(self) -> None:
        self.events: list[OrchestrationAuditEvent] = []

    def record(
        self,
        event: OrchestrationAuditEvent,
    ) -> None:
        self.events.append(event)
