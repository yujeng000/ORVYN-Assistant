"""Audited facade for untrusted knowledge ingestion primitives."""

from datetime import datetime

from interfaces.security import RequestIdentity
from knowledge.audit.events import (
    KnowledgeAuditEvent,
    KnowledgeAuditEventType,
    KnowledgeAuditSink,
)
from knowledge.collectors.runner import BoundedCollectorRunner
from knowledge.contracts.collection import (
    CollectionRequest,
    CollectionResult,
    CollectionStatus,
)
from knowledge.contracts.knowledge import KnowledgeItem
from knowledge.filtering.content import (
    ContentFilterResult,
    FilterDisposition,
    KnowledgeContentFilter,
)
from knowledge.normalization.pipeline import KnowledgeNormalizer
from knowledge.quarantine.store import (
    InMemoryQuarantineStore,
    QuarantineRecord,
)


class AuditedKnowledgeIngestion:
    """Metadata-audited path for collection through normalization."""

    def __init__(
        self,
        *,
        collector: BoundedCollectorRunner,
        content_filter: KnowledgeContentFilter,
        quarantine: InMemoryQuarantineStore,
        normalizer: KnowledgeNormalizer,
        audit: KnowledgeAuditSink,
    ) -> None:
        self._collector = collector
        self._content_filter = content_filter
        self._quarantine = quarantine
        self._normalizer = normalizer
        self._audit = audit

    def collect(
        self,
        request: CollectionRequest,
        *,
        identity: RequestIdentity,
        now: datetime,
    ) -> CollectionResult:
        result = self._collector.collect(
            request,
            now=now,
        )

        if result.status is CollectionStatus.SUCCESS:
            for item in result.items:
                self._record(
                    timestamp=now,
                    event_type=KnowledgeAuditEventType.COLLECTION,
                    request_id=request.request_id,
                    principal_id=identity.principal_id,
                    status=result.status.value,
                    knowledge_id=item.knowledge_id,
                    knowledge_version=item.version,
                )
        else:
            self._record(
                timestamp=now,
                event_type=KnowledgeAuditEventType.COLLECTION,
                request_id=request.request_id,
                principal_id=identity.principal_id,
                status=result.status.value,
                reason_code=result.status.value,
            )

        return result

    def filter(
        self,
        item: KnowledgeItem,
        *,
        request_id: str,
        identity: RequestIdentity,
        now: datetime,
    ) -> ContentFilterResult:
        result = self._content_filter.process(
            item,
            now=now,
        )

        self._record(
            timestamp=now,
            event_type=KnowledgeAuditEventType.FILTER,
            request_id=request_id,
            principal_id=identity.principal_id,
            status=result.disposition.value,
            knowledge_id=result.item.knowledge_id,
            knowledge_version=result.item.version,
            reason_code=(
                None
                if not result.findings
                else result.findings[0].value
            ),
        )

        if result.disposition is FilterDisposition.QUARANTINED:
            self._record(
                timestamp=now,
                event_type=KnowledgeAuditEventType.QUARANTINE,
                request_id=request_id,
                principal_id=identity.principal_id,
                status="required",
                knowledge_id=result.item.knowledge_id,
                knowledge_version=result.item.version,
                reason_code=(
                    result.findings[0].value
                    if result.findings
                    else "security_review"
                ),
            )

        return result

    def quarantine_insert(
        self,
        record: QuarantineRecord,
        *,
        request_id: str,
        identity: RequestIdentity,
    ) -> None:
        self._quarantine.insert(
            record
        )

        self._record(
            timestamp=record.created_at,
            event_type=KnowledgeAuditEventType.QUARANTINE,
            request_id=request_id,
            principal_id=identity.principal_id,
            status="active",
            knowledge_id=record.item.knowledge_id,
            knowledge_version=record.item.version,
            reason_code=record.findings[0].value,
        )

    def release(
        self,
        quarantine_id: str,
        *,
        request_id: str,
        identity: RequestIdentity,
        now: datetime,
    ) -> KnowledgeItem:
        item = self._quarantine.release(
            quarantine_id,
            reviewer_id=identity.principal_id,
            now=now,
        )

        self._record(
            timestamp=now,
            event_type=KnowledgeAuditEventType.QUARANTINE,
            request_id=request_id,
            principal_id=identity.principal_id,
            status="released",
            knowledge_id=item.knowledge_id,
            knowledge_version=item.version,
        )

        return item

    def reject(
        self,
        quarantine_id: str,
        *,
        request_id: str,
        identity: RequestIdentity,
        now: datetime,
    ) -> KnowledgeItem:
        item = self._quarantine.reject(
            quarantine_id,
            reviewer_id=identity.principal_id,
            now=now,
        )

        self._record(
            timestamp=now,
            event_type=KnowledgeAuditEventType.REJECT,
            request_id=request_id,
            principal_id=identity.principal_id,
            status="rejected",
            knowledge_id=item.knowledge_id,
            knowledge_version=item.version,
            reason_code="quarantine_rejected",
        )

        return item

    def normalize(
        self,
        item: KnowledgeItem,
        *,
        request_id: str,
        identity: RequestIdentity,
        now: datetime,
        quarantine_released: bool = False,
    ) -> KnowledgeItem:
        normalized = self._normalizer.normalize(
            item,
            now=now,
            quarantine_released=quarantine_released,
        )

        self._record(
            timestamp=now,
            event_type=KnowledgeAuditEventType.NORMALIZE,
            request_id=request_id,
            principal_id=identity.principal_id,
            status="normalized",
            knowledge_id=normalized.knowledge_id,
            knowledge_version=normalized.version,
        )

        return normalized

    def _record(
        self,
        *,
        timestamp: datetime,
        event_type: KnowledgeAuditEventType,
        request_id: str,
        principal_id: str,
        status: str,
        knowledge_id: str | None = None,
        knowledge_version: int | None = None,
        reason_code: str | None = None,
    ) -> None:
        self._audit.record(
            KnowledgeAuditEvent(
                timestamp=timestamp,
                event_type=event_type,
                request_id=request_id,
                principal_id=principal_id,
                status=status,
                knowledge_id=knowledge_id,
                knowledge_version=knowledge_version,
                reason_code=reason_code,
            )
        )
