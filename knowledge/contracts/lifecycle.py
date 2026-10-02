"""Fail-closed knowledge lifecycle and immutable versioning."""

from dataclasses import replace
from datetime import datetime

from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeStatus,
    ProcessingStage,
    ProcessingStageRecord,
    SourceTrustMetadata,
)


class KnowledgeLifecycleError(RuntimeError):
    pass


_ALLOWED_TRANSITIONS: dict[
    KnowledgeStatus,
    frozenset[KnowledgeStatus],
] = {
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
    KnowledgeStatus.APPROVED: frozenset(
        {
            KnowledgeStatus.REVOKED,
        }
    ),
    KnowledgeStatus.REJECTED: frozenset(),
    KnowledgeStatus.REVOKED: frozenset(),
}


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


class KnowledgeLifecycle:
    def transition(
        self,
        item: KnowledgeItem,
        *,
        target: KnowledgeStatus,
        actor_id: str,
        now: datetime,
        evaluation_reference: str | None = None,
        approval_reference: str | None = None,
        revocation_reference: str | None = None,
        outcome: str | None = None,
    ) -> KnowledgeItem:
        if target not in _ALLOWED_TRANSITIONS[item.status]:
            raise KnowledgeLifecycleError(
                f"invalid knowledge transition: "
                f"{item.status.value} -> {target.value}"
            )

        if now.tzinfo is None:
            raise KnowledgeLifecycleError(
                "knowledge transition clock must be timezone-aware."
            )

        if now < item.updated_at:
            raise KnowledgeLifecycleError(
                "knowledge transition cannot move time backwards."
            )

        next_evaluation = (
            evaluation_reference
            or item.evaluation_reference
        )
        next_approval = (
            approval_reference
            or item.approval_reference
        )
        next_revocation = (
            revocation_reference
            or item.revocation_reference
        )

        if (
            target is KnowledgeStatus.EVALUATED
            and next_evaluation is None
        ):
            raise KnowledgeLifecycleError(
                "evaluated knowledge requires evaluation_reference."
            )

        if (
            target is KnowledgeStatus.APPROVED
            and (
                next_evaluation is None
                or next_approval is None
            )
        ):
            raise KnowledgeLifecycleError(
                "approval requires evaluation and approval references."
            )

        if (
            target is KnowledgeStatus.REVOKED
            and next_revocation is None
        ):
            raise KnowledgeLifecycleError(
                "revocation requires revocation_reference."
            )

        stage = ProcessingStageRecord(
            stage=_STAGE_BY_STATUS[target],
            timestamp=now,
            actor_id=actor_id,
            outcome=outcome or target.value,
        )

        provenance = replace(
            item.provenance,
            stages=(
                *item.provenance.stages,
                stage,
            ),
        )

        return replace(
            item,
            provenance=provenance,
            status=target,
            updated_at=now,
            evaluation_reference=next_evaluation,
            approval_reference=next_approval,
            revocation_reference=next_revocation,
        )


class KnowledgeVersionBuilder:
    """Create a new immutable version instead of overwriting."""

    def next_version(
        self,
        current: KnowledgeItem,
        *,
        content: str,
        content_hash: str,
        provenance: KnowledgeProvenance,
        trust: SourceTrustMetadata,
        now: datetime,
    ) -> KnowledgeItem:
        if now.tzinfo is None:
            raise ValueError(
                "version creation clock must be timezone-aware."
            )

        if now < current.updated_at:
            raise ValueError(
                "new knowledge version cannot predate current version."
            )

        if not content.strip():
            raise ValueError(
                "new knowledge content must not be empty."
            )

        if content_hash == current.content_hash:
            raise ValueError(
                "identical content must not create a new version."
            )

        if provenance.content_hash != content_hash:
            raise ValueError(
                "new version provenance hash mismatch."
            )

        return KnowledgeItem(
            knowledge_id=current.knowledge_id,
            source_id=provenance.source_id,
            source_type=provenance.source_type,
            source_reference=provenance.source_reference,
            collected_at=provenance.collected_at,
            content_hash=content_hash,
            provenance=provenance,
            trust=trust,
            status=KnowledgeStatus.COLLECTED,
            version=current.version + 1,
            content=content,
            created_at=now,
            updated_at=now,
            supersedes_version=current.version,
            evaluation_reference=None,
            approval_reference=None,
            revocation_reference=None,
        )
