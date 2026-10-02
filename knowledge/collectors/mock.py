"""Bounded local collector used for PHASE 15 foundation tests."""

from datetime import datetime

from knowledge.contracts.collection import (
    CollectionRequest,
    CollectionResult,
    CollectionStatus,
)
from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeStatus,
    ProcessingStage,
    ProcessingStageRecord,
    SourceTrustMetadata,
)
from knowledge.policy.limits import KnowledgeResourceLimits
from knowledge.storage.integrity import content_sha256


class MockKnowledgeCollector:
    """No network, shell, tool, agent, privilege, or model access."""

    def __init__(
        self,
        *,
        collector_id: str,
        contents: tuple[str, ...],
        limits: KnowledgeResourceLimits,
    ) -> None:
        if (
            not collector_id
            or collector_id != collector_id.strip()
        ):
            raise ValueError(
                "collector_id must be normalized."
            )

        self._collector_id = collector_id
        self._contents = contents
        self._limits = limits

    @property
    def collector_id(self) -> str:
        return self._collector_id

    def collect(
        self,
        request: CollectionRequest,
        *,
        now: datetime,
    ) -> CollectionResult:
        if now.tzinfo is None:
            raise ValueError(
                "collector clock must be timezone-aware."
            )

        if (
            request.requested_items
            > self._limits.max_items_per_batch
        ):
            return CollectionResult(
                status=CollectionStatus.RESOURCE_LIMIT,
                items=(),
                error="Requested item count exceeds collector limit.",
            )

        selected = self._contents[
            : request.requested_items
        ]

        if not selected:
            return CollectionResult(
                status=CollectionStatus.FAILED,
                items=(),
                error="Collector has no source content.",
            )

        items: list[KnowledgeItem] = []

        for index, content in enumerate(
            selected,
            start=1,
        ):
            if (
                not content.strip()
                or len(content)
                > self._limits.max_content_chars
            ):
                return CollectionResult(
                    status=CollectionStatus.RESOURCE_LIMIT,
                    items=(),
                    error="Collected content violates resource limits.",
                )

            digest = content_sha256(content)

            trust = SourceTrustMetadata()

            provenance = KnowledgeProvenance(
                source_id=request.source_id,
                source_type=request.source_type,
                source_reference=request.source_reference,
                collected_at=now,
                content_hash=digest,
                trust=trust,
                stages=(
                    ProcessingStageRecord(
                        stage=ProcessingStage.COLLECTED,
                        timestamp=now,
                        actor_id=self.collector_id,
                        outcome="raw_candidate_collected",
                    ),
                ),
            )

            items.append(
                KnowledgeItem(
                    knowledge_id=(
                        f"{request.request_id}-k{index}"
                    ),
                    source_id=request.source_id,
                    source_type=request.source_type,
                    source_reference=(
                        request.source_reference
                    ),
                    collected_at=now,
                    content_hash=digest,
                    provenance=provenance,
                    trust=trust,
                    status=KnowledgeStatus.COLLECTED,
                    version=1,
                    content=content,
                    created_at=now,
                    updated_at=now,
                )
            )

        return CollectionResult(
            status=CollectionStatus.SUCCESS,
            items=tuple(items),
        )
