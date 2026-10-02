"""Metadata-only PHASE 15 knowledge and learning audit contracts."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol


class KnowledgeAuditEventType(StrEnum):
    COLLECTION = "collection"
    FILTER = "filter"
    QUARANTINE = "quarantine"
    NORMALIZE = "normalize"
    EVALUATE = "evaluate"
    APPROVAL = "approval"
    REJECT = "reject"
    RETRIEVE = "retrieve"
    REVOKE = "revoke"
    INVALIDATE = "invalidate"
    DELETE = "delete"
    DATASET_BUILD = "dataset_build"
    TRAINING_CANDIDATE = "training_candidate"
    MODEL_EVALUATION = "model_evaluation"
    MODEL_PROMOTION = "model_promotion"
    MODEL_ROLLBACK = "model_rollback"


@dataclass(frozen=True, slots=True)
class KnowledgeAuditEvent:
    """Audit metadata only; raw knowledge content is never stored here."""

    timestamp: datetime
    event_type: KnowledgeAuditEventType
    request_id: str
    principal_id: str
    status: str
    knowledge_id: str | None = None
    knowledge_version: int | None = None
    dataset_id: str | None = None
    dataset_version: int | None = None
    model_id: str | None = None
    model_version: int | None = None
    reason_code: str | None = None

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError(
                "knowledge audit timestamp must be timezone-aware."
            )

        for required_name, required_value in (
            ("request_id", self.request_id),
            ("principal_id", self.principal_id),
            ("status", self.status),
        ):
            if (
                not required_value
                or required_value != required_value.strip()
            ):
                raise ValueError(
                    f"{required_name} must be a normalized non-empty string."
                )

        for optional_name, optional_value in (
            ("knowledge_id", self.knowledge_id),
            ("dataset_id", self.dataset_id),
            ("model_id", self.model_id),
            ("reason_code", self.reason_code),
        ):
            if optional_value is not None and (
                not optional_value
                or optional_value != optional_value.strip()
            ):
                raise ValueError(
                    f"{optional_name} must be normalized when present."
                )

        for version_name, version_value in (
            ("knowledge_version", self.knowledge_version),
            ("dataset_version", self.dataset_version),
            ("model_version", self.model_version),
        ):
            if version_value is not None and version_value <= 0:
                raise ValueError(
                    f"{version_name} must be positive when present."
                )


class KnowledgeAuditSink(Protocol):
    def record(
        self,
        event: KnowledgeAuditEvent,
    ) -> None:
        ...


class InMemoryKnowledgeAuditSink:
    def __init__(self) -> None:
        self._events: list[KnowledgeAuditEvent] = []

    def record(
        self,
        event: KnowledgeAuditEvent,
    ) -> None:
        self._events.append(event)

    @property
    def events(self) -> tuple[KnowledgeAuditEvent, ...]:
        return tuple(self._events)
