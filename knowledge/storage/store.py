"""Version-aware in-memory knowledge store.

This is the PHASE 15 foundation backend assumed by the existing contracts and
tests. It is deliberately process-local: records do not survive a restart.
Durable persistence, encryption at rest, backup, and retention require a
separate architecture decision.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from threading import RLock
from typing import Protocol

from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeSourceType,
    KnowledgeStatus,
    ProcessingStage,
)
from knowledge.contracts.lifecycle import KnowledgeLifecycle
from knowledge.storage.integrity import content_sha256
from memory.contracts import MemoryPayload
from memory.safety import BasicMemorySecretDetector, MemorySecretDetector


class KnowledgePersistenceError(RuntimeError):
    """Raised when a knowledge record cannot be stored or mutated safely."""


class KnowledgePersistenceState(StrEnum):
    ACTIVE = "active"
    INVALIDATED = "invalidated"
    DELETED = "deleted"


@dataclass(frozen=True, slots=True)
class KnowledgeStorageMetadata:
    """Metadata-only view of a stored knowledge version."""

    knowledge_id: str
    version: int
    status: KnowledgeStatus
    content_hash: str
    source_id: str
    source_type: KnowledgeSourceType
    created_at: datetime
    updated_at: datetime
    persistence_state: KnowledgePersistenceState


class KnowledgeStore(Protocol):
    """Storage boundary used by evaluation, retrieval, and management."""

    def insert_candidate(self, item: KnowledgeItem) -> None:
        ...

    def get_version(
        self,
        knowledge_id: str,
        version: int,
    ) -> KnowledgeItem | None:
        ...

    def update_lifecycle(self, item: KnowledgeItem) -> None:
        ...

    def retrieve_approved(self) -> tuple[KnowledgeItem, ...]:
        ...

    def revoke(
        self,
        knowledge_id: str,
        version: int,
        *,
        actor_id: str,
        revocation_reference: str,
        now: datetime,
    ) -> KnowledgeItem:
        ...

    def invalidate(self, knowledge_id: str, version: int) -> bool:
        ...

    def delete(self, knowledge_id: str, version: int) -> bool:
        ...

    def list_metadata(self) -> tuple[KnowledgeStorageMetadata, ...]:
        ...


@dataclass(slots=True)
class _StoredRecord:
    item: KnowledgeItem | None
    metadata: KnowledgeStorageMetadata


_ALLOWED_TRANSITIONS: dict[KnowledgeStatus, frozenset[KnowledgeStatus]] = {
    KnowledgeStatus.COLLECTED: frozenset(
        {
            KnowledgeStatus.FILTERED,
            KnowledgeStatus.QUARANTINED,
            KnowledgeStatus.REJECTED,
        }
    ),
    KnowledgeStatus.FILTERED: frozenset(
        {
            KnowledgeStatus.NORMALIZED,
            KnowledgeStatus.QUARANTINED,
            KnowledgeStatus.REJECTED,
        }
    ),
    KnowledgeStatus.QUARANTINED: frozenset(
        {
            KnowledgeStatus.NORMALIZED,
            KnowledgeStatus.REJECTED,
        }
    ),
    KnowledgeStatus.NORMALIZED: frozenset(
        {
            KnowledgeStatus.CANDIDATE,
            KnowledgeStatus.QUARANTINED,
            KnowledgeStatus.REJECTED,
        }
    ),
    KnowledgeStatus.CANDIDATE: frozenset(
        {
            KnowledgeStatus.EVALUATED,
            KnowledgeStatus.QUARANTINED,
            KnowledgeStatus.REJECTED,
        }
    ),
    KnowledgeStatus.EVALUATED: frozenset(
        {
            KnowledgeStatus.APPROVED,
            KnowledgeStatus.REJECTED,
            KnowledgeStatus.QUARANTINED,
        }
    ),
    KnowledgeStatus.APPROVED: frozenset({KnowledgeStatus.REVOKED}),
    KnowledgeStatus.REJECTED: frozenset(),
    KnowledgeStatus.REVOKED: frozenset(),
}

_INSERTABLE_STATUSES = frozenset(
    {
        KnowledgeStatus.COLLECTED,
        KnowledgeStatus.FILTERED,
        KnowledgeStatus.QUARANTINED,
        KnowledgeStatus.NORMALIZED,
        KnowledgeStatus.CANDIDATE,
        KnowledgeStatus.EVALUATED,
    }
)

_STAGE_BY_STATUS = {
    KnowledgeStatus.COLLECTED: ProcessingStage.COLLECTED,
    KnowledgeStatus.FILTERED: ProcessingStage.FILTERED,
    KnowledgeStatus.QUARANTINED: ProcessingStage.QUARANTINED,
    KnowledgeStatus.NORMALIZED: ProcessingStage.NORMALIZED,
    KnowledgeStatus.CANDIDATE: ProcessingStage.CANDIDATE,
    KnowledgeStatus.EVALUATED: ProcessingStage.EVALUATED,
    KnowledgeStatus.APPROVED: ProcessingStage.APPROVED,
    KnowledgeStatus.REJECTED: ProcessingStage.REJECTED,
    KnowledgeStatus.REVOKED: ProcessingStage.REVOKED,
}

_DELETABLE_ACTIVE_STATUSES = frozenset(
    {
        KnowledgeStatus.REJECTED,
        KnowledgeStatus.REVOKED,
    }
)


class InMemoryKnowledgeStore:
    """Fail-closed, version-aware, process-local knowledge store."""

    def __init__(
        self,
        *,
        secret_detector: MemorySecretDetector | None = None,
    ) -> None:
        self._records: dict[tuple[str, int], _StoredRecord] = {}
        self._lock = RLock()
        self._secret_detector = secret_detector or BasicMemorySecretDetector()
        self._lifecycle = KnowledgeLifecycle()

    def insert_candidate(self, item: KnowledgeItem) -> None:
        """Insert a new pre-approval knowledge version exactly once."""

        self._validate_item(item)
        if item.status not in _INSERTABLE_STATUSES:
            raise KnowledgePersistenceError(
                "only pre-approval knowledge can be inserted as a candidate."
            )

        key = (item.knowledge_id, item.version)
        with self._lock:
            if key in self._records:
                raise KnowledgePersistenceError(
                    "knowledge version already exists."
                )
            self._records[key] = _StoredRecord(
                item=item,
                metadata=self._metadata(
                    item,
                    KnowledgePersistenceState.ACTIVE,
                ),
            )

    def get_version(
        self,
        knowledge_id: str,
        version: int,
    ) -> KnowledgeItem | None:
        """Return an active version, failing closed after invalidation."""

        with self._lock:
            record = self._records.get((knowledge_id, version))
            if (
                record is None
                or record.item is None
                or record.metadata.persistence_state
                is not KnowledgePersistenceState.ACTIVE
            ):
                return None
            return record.item

    def update_lifecycle(self, item: KnowledgeItem) -> None:
        """Apply one valid lifecycle transition to an existing version."""

        self._validate_item(item)
        key = (item.knowledge_id, item.version)
        with self._lock:
            record = self._records.get(key)
            if record is None or record.item is None:
                raise KnowledgePersistenceError(
                    "knowledge version does not exist."
                )
            if (
                record.metadata.persistence_state
                is not KnowledgePersistenceState.ACTIVE
            ):
                raise KnowledgePersistenceError(
                    "inactive knowledge cannot change lifecycle."
                )

            current = record.item
            self._validate_lifecycle_update(current, item)
            record.item = item
            record.metadata = self._metadata(
                item,
                KnowledgePersistenceState.ACTIVE,
            )

    def retrieve_approved(self) -> tuple[KnowledgeItem, ...]:
        """Return only active approved versions in deterministic order."""

        with self._lock:
            approved = [
                record.item
                for record in self._records.values()
                if record.item is not None
                and record.metadata.persistence_state
                is KnowledgePersistenceState.ACTIVE
                and record.item.status is KnowledgeStatus.APPROVED
            ]

        for item in approved:
            self._validate_item(item)

        return tuple(
            sorted(
                approved,
                key=lambda item: (item.knowledge_id, item.version),
            )
        )

    def revoke(
        self,
        knowledge_id: str,
        version: int,
        *,
        actor_id: str,
        revocation_reference: str,
        now: datetime,
    ) -> KnowledgeItem:
        """Revoke one active approved version through the lifecycle."""

        with self._lock:
            record = self._records.get((knowledge_id, version))
            if record is None or record.item is None:
                raise KnowledgePersistenceError(
                    "knowledge version does not exist."
                )
            if (
                record.metadata.persistence_state
                is not KnowledgePersistenceState.ACTIVE
            ):
                raise KnowledgePersistenceError(
                    "inactive knowledge cannot be revoked."
                )
            if record.item.status is not KnowledgeStatus.APPROVED:
                raise KnowledgePersistenceError(
                    "only approved knowledge can be revoked."
                )

            try:
                revoked = self._lifecycle.transition(
                    record.item,
                    target=KnowledgeStatus.REVOKED,
                    actor_id=actor_id,
                    now=now,
                    revocation_reference=revocation_reference,
                    outcome="knowledge_revoked",
                )
            except Exception as error:
                raise KnowledgePersistenceError(
                    "knowledge revocation is not valid."
                ) from error

            self._validate_item(revoked)
            record.item = revoked
            record.metadata = self._metadata(
                revoked,
                KnowledgePersistenceState.ACTIVE,
            )
            return revoked

    def invalidate(self, knowledge_id: str, version: int) -> bool:
        """Make a version unavailable without deleting its metadata."""

        with self._lock:
            record = self._records.get((knowledge_id, version))
            if (
                record is None
                or record.item is None
                or record.metadata.persistence_state
                is not KnowledgePersistenceState.ACTIVE
            ):
                return False

            record.metadata = self._with_state(
                record.metadata,
                KnowledgePersistenceState.INVALIDATED,
            )
            return True

    def delete(self, knowledge_id: str, version: int) -> bool:
        """Delete content only after a version is no longer active."""

        with self._lock:
            record = self._records.get((knowledge_id, version))
            if record is None or record.item is None:
                return False

            state = record.metadata.persistence_state
            if state is KnowledgePersistenceState.DELETED:
                return False
            if (
                state is KnowledgePersistenceState.ACTIVE
                and record.item.status not in _DELETABLE_ACTIVE_STATUSES
            ):
                raise KnowledgePersistenceError(
                    "active knowledge cannot be deleted."
                )

            record.item = None
            record.metadata = self._with_state(
                record.metadata,
                KnowledgePersistenceState.DELETED,
            )
            return True

    def list_metadata(self) -> tuple[KnowledgeStorageMetadata, ...]:
        """Return deterministic metadata without knowledge content."""

        with self._lock:
            metadata = [
                record.metadata for record in self._records.values()
            ]
        return tuple(
            sorted(
                metadata,
                key=lambda item: (item.knowledge_id, item.version),
            )
        )

    def _validate_item(self, item: KnowledgeItem) -> None:
        if content_sha256(item.content) != item.content_hash:
            raise KnowledgePersistenceError(
                "knowledge content hash mismatch."
            )
        if item.provenance.content_hash != item.content_hash:
            raise KnowledgePersistenceError(
                "knowledge provenance hash mismatch."
            )
        if self._secret_detector.contains_secret(
            MemoryPayload(content=item.content)
        ):
            raise KnowledgePersistenceError(
                "secret-bearing knowledge cannot be stored."
            )

    @staticmethod
    def _validate_lifecycle_update(
        current: KnowledgeItem,
        updated: KnowledgeItem,
    ) -> None:
        if updated.status is KnowledgeStatus.REVOKED:
            raise KnowledgePersistenceError(
                "knowledge revocation must use the revoke operation."
            )
        if updated.status not in _ALLOWED_TRANSITIONS[current.status]:
            raise KnowledgePersistenceError(
                "invalid knowledge lifecycle transition."
            )
        if (
            updated.status is KnowledgeStatus.EVALUATED
            and updated.evaluation_reference is None
        ):
            raise KnowledgePersistenceError(
                "evaluated knowledge requires evaluation_reference."
            )
        if updated.updated_at < current.updated_at:
            raise KnowledgePersistenceError(
                "knowledge lifecycle cannot move time backwards."
            )

        immutable_fields = (
            "knowledge_id",
            "source_id",
            "source_type",
            "source_reference",
            "collected_at",
            "content_hash",
            "trust",
            "version",
            "content",
            "created_at",
            "supersedes_version",
        )
        for field in immutable_fields:
            if getattr(updated, field) != getattr(current, field):
                raise KnowledgePersistenceError(
                    "knowledge lifecycle update changed immutable data."
                )

        current_provenance = current.provenance
        updated_provenance = updated.provenance
        if (
            updated_provenance.source_id != current_provenance.source_id
            or updated_provenance.source_type
            is not current_provenance.source_type
            or updated_provenance.source_reference
            != current_provenance.source_reference
            or updated_provenance.collected_at
            != current_provenance.collected_at
            or updated_provenance.content_hash
            != current_provenance.content_hash
            or updated_provenance.trust != current_provenance.trust
            or updated_provenance.stages[: len(current_provenance.stages)]
            != current_provenance.stages
            or len(updated_provenance.stages)
            != len(current_provenance.stages) + 1
            or updated_provenance.stages[-1].stage
            is not _STAGE_BY_STATUS[updated.status]
            or updated_provenance.stages[-1].timestamp != updated.updated_at
        ):
            raise KnowledgePersistenceError(
                "knowledge lifecycle update changed provenance."
            )

        for field in (
            "evaluation_reference",
            "approval_reference",
            "revocation_reference",
        ):
            current_reference = getattr(current, field)
            if (
                current_reference is not None
                and getattr(updated, field) != current_reference
            ):
                raise KnowledgePersistenceError(
                    "knowledge lifecycle reference cannot change."
                )

    @staticmethod
    def _metadata(
        item: KnowledgeItem,
        state: KnowledgePersistenceState,
    ) -> KnowledgeStorageMetadata:
        return KnowledgeStorageMetadata(
            knowledge_id=item.knowledge_id,
            version=item.version,
            status=item.status,
            content_hash=item.content_hash,
            source_id=item.source_id,
            source_type=item.source_type,
            created_at=item.created_at,
            updated_at=item.updated_at,
            persistence_state=state,
        )

    @staticmethod
    def _with_state(
        metadata: KnowledgeStorageMetadata,
        state: KnowledgePersistenceState,
    ) -> KnowledgeStorageMetadata:
        return KnowledgeStorageMetadata(
            knowledge_id=metadata.knowledge_id,
            version=metadata.version,
            status=metadata.status,
            content_hash=metadata.content_hash,
            source_id=metadata.source_id,
            source_type=metadata.source_type,
            created_at=metadata.created_at,
            updated_at=metadata.updated_at,
            persistence_state=state,
        )
