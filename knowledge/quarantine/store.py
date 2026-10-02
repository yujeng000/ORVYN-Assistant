"""Isolated in-memory quarantine foundation."""

from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum

from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeStatus,
)
from knowledge.contracts.lifecycle import KnowledgeLifecycle
from knowledge.filtering.content import FilterFinding


class QuarantineRecordStatus(StrEnum):
    ACTIVE = "active"
    RELEASED = "released"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class QuarantineRecord:
    quarantine_id: str
    item: KnowledgeItem
    findings: tuple[FilterFinding, ...]
    status: QuarantineRecordStatus
    created_at: datetime
    reviewed_at: datetime | None = None
    reviewer_id: str | None = None

    def __post_init__(self) -> None:
        if (
            not self.quarantine_id
            or self.quarantine_id
            != self.quarantine_id.strip()
        ):
            raise ValueError(
                "quarantine_id must be normalized."
            )

        if self.item.status is not KnowledgeStatus.QUARANTINED:
            raise ValueError(
                "quarantine store only accepts QUARANTINED knowledge."
            )

        if not self.findings:
            raise ValueError(
                "quarantine record requires findings."
            )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "quarantine created_at must be timezone-aware."
            )


class InMemoryQuarantineStore:
    def __init__(self) -> None:
        self._records: dict[str, QuarantineRecord] = {}
        self._lifecycle = KnowledgeLifecycle()

    def insert(
        self,
        record: QuarantineRecord,
    ) -> None:
        if record.quarantine_id in self._records:
            raise ValueError(
                "quarantine_id already exists."
            )

        self._records[record.quarantine_id] = record

    def get(
        self,
        quarantine_id: str,
    ) -> QuarantineRecord | None:
        return self._records.get(
            quarantine_id
        )

    def release(
        self,
        quarantine_id: str,
        *,
        reviewer_id: str,
        now: datetime,
    ) -> KnowledgeItem:
        record = self._active(
            quarantine_id
        )

        self._records[quarantine_id] = replace(
            record,
            status=QuarantineRecordStatus.RELEASED,
            reviewed_at=now,
            reviewer_id=reviewer_id,
        )

        return record.item

    def reject(
        self,
        quarantine_id: str,
        *,
        reviewer_id: str,
        now: datetime,
    ) -> KnowledgeItem:
        record = self._active(
            quarantine_id
        )

        rejected = self._lifecycle.transition(
            record.item,
            target=KnowledgeStatus.REJECTED,
            actor_id=reviewer_id,
            now=now,
            outcome="quarantine_rejected",
        )

        self._records[quarantine_id] = replace(
            record,
            status=QuarantineRecordStatus.REJECTED,
            reviewed_at=now,
            reviewer_id=reviewer_id,
        )

        return rejected

    def _active(
        self,
        quarantine_id: str,
    ) -> QuarantineRecord:
        try:
            record = self._records[
                quarantine_id
            ]
        except KeyError as exc:
            raise KeyError(
                "unknown quarantine record."
            ) from exc

        if (
            record.status
            is not QuarantineRecordStatus.ACTIVE
        ):
            raise RuntimeError(
                "quarantine record is no longer active."
            )

        return record
