"""Security-gated persistent memory service."""

from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from interfaces.security import (
    AuthorizationDecision,
    RequestIdentity,
    SecurityRequest,
)
from memory.audit import (
    MemoryAuditEvent,
    MemoryAuditSink,
    MemoryAuditStatus,
)
from memory.contracts import (
    MemoryDraft,
    MemoryDurability,
    MemoryFilter,
    MemoryRecord,
    MemorySensitivity,
    MemoryStatus,
)
from memory.policy import (
    MEMORY_CREATE_PERSISTENT,
    MEMORY_CREATE_SENSITIVE,
    MEMORY_DELETE,
    MEMORY_INVALIDATE,
    MEMORY_READ,
    MEMORY_UPDATE,
)
from memory.retrieval import MemoryRetriever
from memory.safety import MemorySecretDetector
from memory.store import MemoryStore
from security.authorizer import SecurityAuthorizer


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_memory_id() -> str:
    return uuid4().hex


class MemoryOperationStatus(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    NOT_FOUND = "not_found"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class MemoryOperationResult:
    status: MemoryOperationStatus
    reason: str
    record: MemoryRecord | None = None


@dataclass(frozen=True, slots=True)
class MemoryQueryResult:
    status: MemoryOperationStatus
    reason: str
    records: tuple[MemoryRecord, ...] = ()


class MemoryService:
    def __init__(
        self,
        *,
        store: MemoryStore,
        retriever: MemoryRetriever,
        authorizer: SecurityAuthorizer,
        secret_detector: MemorySecretDetector,
        audit: MemoryAuditSink,
        clock: Callable[[], datetime] = _utc_now,
        id_factory: Callable[[], str] = _new_memory_id,
    ) -> None:
        self._store = store
        self._retriever = retriever
        self._authorizer = authorizer
        self._secret_detector = secret_detector
        self._audit = audit
        self._clock = clock
        self._id_factory = id_factory

    def create_persistent(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        draft: MemoryDraft,
        approval_id: str | None = None,
    ) -> MemoryOperationResult:
        if self._secret_detector.contains_secret(draft.payload):
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=MEMORY_CREATE_PERSISTENT,
                memory_id=None,
                reason="Secret-like data must not be persisted to memory.",
            )

        action = (
            MEMORY_CREATE_SENSITIVE
            if draft.sensitivity is MemorySensitivity.SENSITIVE
            else MEMORY_CREATE_PERSISTENT
        )

        if not self._authorized(
            request_id=request_id,
            identity=identity,
            action=action,
            approval_id=approval_id,
        ):
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=action,
                memory_id=None,
                reason="Memory creation denied by policy.",
            )

        now = self._clock()
        record = MemoryRecord(
            memory_id=self._id_factory(),
            created_at=now,
            updated_at=now,
            category=draft.category,
            payload=draft.payload,
            source=draft.source,
            owner_principal_id=identity.principal_id,
            durability=MemoryDurability.PERSISTENT,
            sensitivity=draft.sensitivity,
            status=MemoryStatus.ACTIVE,
            confidence=draft.confidence,
            retention=draft.retention,
        )

        try:
            self._store.create(record)
        except Exception:
            return self._error(
                request_id=request_id,
                identity=identity,
                action=action,
                memory_id=record.memory_id,
                reason="Memory storage failed closed.",
            )

        self._record(
            request_id=request_id,
            identity=identity,
            action=action,
            memory_id=record.memory_id,
            decision=AuthorizationDecision.ALLOW,
            status=MemoryAuditStatus.SUCCESS,
            reason="Persistent memory created.",
        )

        return MemoryOperationResult(
            status=MemoryOperationStatus.SUCCESS,
            reason="Persistent memory created.",
            record=record,
        )

    def exact_retrieve(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        memory_id: str,
    ) -> MemoryOperationResult:
        if not memory_id.strip():
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=MEMORY_READ,
                memory_id=None,
                reason="Invalid memory identifier.",
            )

        if not self._authorized(
            request_id=request_id,
            identity=identity,
            action=MEMORY_READ,
        ):
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=MEMORY_READ,
                memory_id=memory_id,
                reason="Memory retrieval denied by policy.",
            )

        try:
            record = self._retriever.exact(memory_id)
        except Exception:
            return self._error(
                request_id=request_id,
                identity=identity,
                action=MEMORY_READ,
                memory_id=memory_id,
                reason="Memory retrieval failed closed.",
            )

        if record is None or not isinstance(record, MemoryRecord):
            return self._not_found(
                request_id=request_id,
                identity=identity,
                memory_id=memory_id,
            )

        if record.memory_id != memory_id:
            return self._error(
                request_id=request_id,
                identity=identity,
                action=MEMORY_READ,
                memory_id=memory_id,
                reason="Corrupted memory record rejected.",
            )

        if record.owner_principal_id != identity.principal_id:
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=MEMORY_READ,
                memory_id=memory_id,
                reason="Memory access control denied.",
            )

        if record.status is not MemoryStatus.ACTIVE:
            return self._not_found(
                request_id=request_id,
                identity=identity,
                memory_id=memory_id,
            )

        self._record(
            request_id=request_id,
            identity=identity,
            action=MEMORY_READ,
            memory_id=memory_id,
            decision=AuthorizationDecision.ALLOW,
            status=MemoryAuditStatus.SUCCESS,
            reason="Memory retrieved.",
        )

        return MemoryOperationResult(
            status=MemoryOperationStatus.SUCCESS,
            reason="Memory retrieved.",
            record=record,
        )

    def filtered_retrieve(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        query_filter: MemoryFilter,
    ) -> MemoryQueryResult:
        return self._query(
            request_id=request_id,
            identity=identity,
            query_filter=query_filter,
            query=None,
            max_results=None,
        )

    def relevant_retrieve(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        query: str,
        query_filter: MemoryFilter,
        max_results: int,
    ) -> MemoryQueryResult:
        return self._query(
            request_id=request_id,
            identity=identity,
            query_filter=query_filter,
            query=query,
            max_results=max_results,
        )

    def update(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        memory_id: str,
        draft: MemoryDraft,
        approval_id: str | None = None,
    ) -> MemoryOperationResult:
        if self._secret_detector.contains_secret(draft.payload):
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=MEMORY_UPDATE,
                memory_id=memory_id,
                reason="Secret-like data must not be persisted to memory.",
            )

        if draft.sensitivity is MemorySensitivity.SENSITIVE:
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=MEMORY_UPDATE,
                memory_id=memory_id,
                reason="Sensitive memory update denied by default policy.",
            )

        if not self._authorized(
            request_id=request_id,
            identity=identity,
            action=MEMORY_UPDATE,
            approval_id=approval_id,
        ):
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=MEMORY_UPDATE,
                memory_id=memory_id,
                reason="Memory update denied by policy.",
            )

        try:
            existing = self._store.get(memory_id)
        except Exception:
            return self._error(
                request_id=request_id,
                identity=identity,
                action=MEMORY_UPDATE,
                memory_id=memory_id,
                reason="Memory storage failed closed.",
            )

        if existing is None:
            return self._not_found(
                request_id=request_id,
                identity=identity,
                memory_id=memory_id,
                action=MEMORY_UPDATE,
            )

        if existing.owner_principal_id != identity.principal_id:
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=MEMORY_UPDATE,
                memory_id=memory_id,
                reason="Memory access control denied.",
            )

        updated = replace(
            existing,
            updated_at=self._clock(),
            category=draft.category,
            payload=draft.payload,
            source=draft.source,
            sensitivity=draft.sensitivity,
            confidence=draft.confidence,
            retention=draft.retention,
        )

        try:
            self._store.update(updated)
        except Exception:
            return self._error(
                request_id=request_id,
                identity=identity,
                action=MEMORY_UPDATE,
                memory_id=memory_id,
                reason="Memory update failed closed.",
            )

        self._record(
            request_id=request_id,
            identity=identity,
            action=MEMORY_UPDATE,
            memory_id=memory_id,
            decision=AuthorizationDecision.ALLOW,
            status=MemoryAuditStatus.SUCCESS,
            reason="Memory updated.",
        )

        return MemoryOperationResult(
            status=MemoryOperationStatus.SUCCESS,
            reason="Memory updated.",
            record=updated,
        )

    def delete(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        memory_id: str,
        approval_id: str | None = None,
    ) -> MemoryOperationResult:
        return self._modify_status_or_delete(
            request_id=request_id,
            identity=identity,
            memory_id=memory_id,
            action=MEMORY_DELETE,
            approval_id=approval_id,
            invalidate=False,
        )

    def invalidate(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        memory_id: str,
        approval_id: str | None = None,
    ) -> MemoryOperationResult:
        return self._modify_status_or_delete(
            request_id=request_id,
            identity=identity,
            memory_id=memory_id,
            action=MEMORY_INVALIDATE,
            approval_id=approval_id,
            invalidate=True,
        )

    def _query(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        query_filter: MemoryFilter,
        query: str | None,
        max_results: int | None,
    ) -> MemoryQueryResult:
        if not self._authorized(
            request_id=request_id,
            identity=identity,
            action=MEMORY_READ,
        ):
            return MemoryQueryResult(
                status=MemoryOperationStatus.DENIED,
                reason="Memory retrieval denied by policy.",
            )

        try:
            if query is None:
                records = self._retriever.filtered(query_filter)
            else:
                records = self._retriever.relevant(
                    query,
                    query_filter=query_filter,
                    max_results=max_results or 0,
                )
        except Exception:
            self._record(
                request_id=request_id,
                identity=identity,
                action=MEMORY_READ,
                memory_id=None,
                decision=AuthorizationDecision.DENY,
                status=MemoryAuditStatus.ERROR,
                reason="Memory retrieval failed closed.",
            )
            return MemoryQueryResult(
                status=MemoryOperationStatus.ERROR,
                reason="Memory retrieval failed closed.",
            )

        owned = tuple(
            record
            for record in records
            if isinstance(record, MemoryRecord)
            and record.owner_principal_id == identity.principal_id
            and record.status is MemoryStatus.ACTIVE
        )

        self._record(
            request_id=request_id,
            identity=identity,
            action=MEMORY_READ,
            memory_id=None,
            decision=AuthorizationDecision.ALLOW,
            status=MemoryAuditStatus.SUCCESS,
            reason="Memory query completed.",
        )

        return MemoryQueryResult(
            status=MemoryOperationStatus.SUCCESS,
            reason="Memory query completed.",
            records=owned,
        )

    def _modify_status_or_delete(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        memory_id: str,
        action: str,
        approval_id: str | None,
        invalidate: bool,
    ) -> MemoryOperationResult:
        if not self._authorized(
            request_id=request_id,
            identity=identity,
            action=action,
            approval_id=approval_id,
        ):
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=action,
                memory_id=memory_id,
                reason="Memory modification denied by policy.",
            )

        try:
            existing = self._store.get(memory_id)
        except Exception:
            return self._error(
                request_id=request_id,
                identity=identity,
                action=action,
                memory_id=memory_id,
                reason="Memory storage failed closed.",
            )

        if existing is None:
            return self._not_found(
                request_id=request_id,
                identity=identity,
                memory_id=memory_id,
                action=action,
            )

        if existing.owner_principal_id != identity.principal_id:
            return self._deny(
                request_id=request_id,
                identity=identity,
                action=action,
                memory_id=memory_id,
                reason="Memory access control denied.",
            )

        try:
            if invalidate:
                changed = replace(
                    existing,
                    updated_at=self._clock(),
                    status=MemoryStatus.INVALIDATED,
                )
                self._store.update(changed)
            else:
                self._store.delete(memory_id)
                changed = None
        except Exception:
            return self._error(
                request_id=request_id,
                identity=identity,
                action=action,
                memory_id=memory_id,
                reason="Memory modification failed closed.",
            )

        self._record(
            request_id=request_id,
            identity=identity,
            action=action,
            memory_id=memory_id,
            decision=AuthorizationDecision.ALLOW,
            status=MemoryAuditStatus.SUCCESS,
            reason="Memory modification completed.",
        )

        return MemoryOperationResult(
            status=MemoryOperationStatus.SUCCESS,
            reason="Memory modification completed.",
            record=changed,
        )

    def _authorized(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        action: str,
        approval_id: str | None = None,
    ) -> bool:
        result = self._authorizer.authorize(
            SecurityRequest(
                request_id=request_id,
                identity=identity,
                action_name=action,
                approval_id=approval_id,
            )
        )
        return result.allowed

    def _deny(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        action: str,
        memory_id: str | None,
        reason: str,
    ) -> MemoryOperationResult:
        self._record(
            request_id=request_id,
            identity=identity,
            action=action,
            memory_id=memory_id,
            decision=AuthorizationDecision.DENY,
            status=MemoryAuditStatus.DENIED,
            reason=reason,
        )
        return MemoryOperationResult(
            status=MemoryOperationStatus.DENIED,
            reason=reason,
        )

    def _not_found(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        memory_id: str,
        action: str = MEMORY_READ,
    ) -> MemoryOperationResult:
        self._record(
            request_id=request_id,
            identity=identity,
            action=action,
            memory_id=memory_id,
            decision=AuthorizationDecision.DENY,
            status=MemoryAuditStatus.NOT_FOUND,
            reason="Memory not found.",
        )
        return MemoryOperationResult(
            status=MemoryOperationStatus.NOT_FOUND,
            reason="Memory not found.",
        )

    def _error(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        action: str,
        memory_id: str | None,
        reason: str,
    ) -> MemoryOperationResult:
        self._record(
            request_id=request_id,
            identity=identity,
            action=action,
            memory_id=memory_id,
            decision=AuthorizationDecision.DENY,
            status=MemoryAuditStatus.ERROR,
            reason=reason,
        )
        return MemoryOperationResult(
            status=MemoryOperationStatus.ERROR,
            reason=reason,
        )

    def _record(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        action: str,
        memory_id: str | None,
        decision: AuthorizationDecision,
        status: MemoryAuditStatus,
        reason: str,
    ) -> None:
        event = MemoryAuditEvent(
            timestamp=self._clock(),
            request_id=request_id,
            principal_id=identity.principal_id,
            action=action,
            memory_id=memory_id,
            decision=decision,
            status=status,
            reason=reason,
        )

        with suppress(Exception):
            self._audit.record(event)
