"""PHASE 15 provenance, lifecycle, and versioning tests."""

import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeSourceType,
    KnowledgeStatus,
    ProcessingStage,
    ProcessingStageRecord,
    SourceTrustLevel,
    SourceTrustMetadata,
)
from knowledge.contracts.lifecycle import (
    KnowledgeLifecycle,
    KnowledgeLifecycleError,
    KnowledgeVersionBuilder,
)
from knowledge.provenance.reputation import (
    InMemorySourceReputationRegistry,
    SourceReputationRecord,
)
from knowledge.provenance.validation import (
    ProvenanceFailureCode,
    ProvenanceValidator,
)

NOW = datetime(
    2026,
    10,
    3,
    0,
    30,
    tzinfo=UTC,
)


def _hash(content):
    return hashlib.sha256(
        content.encode()
    ).hexdigest()


def _trust(score=0.8):
    return SourceTrustMetadata(
        level=SourceTrustLevel.HIGH,
        reputation_score=score,
        assessor_id="reputation.engine",
        assessed_at=NOW,
        reasons=("verified provenance history",),
    )


def _provenance(
    content,
    *,
    collected_at=NOW,
):
    return KnowledgeProvenance(
        source_id="source-1",
        source_type=KnowledgeSourceType.DOCUMENT,
        source_reference="ref:source-1",
        collected_at=collected_at,
        content_hash=_hash(content),
        trust=_trust(),
        stages=(
            ProcessingStageRecord(
                stage=ProcessingStage.COLLECTED,
                timestamp=collected_at,
                actor_id="collector.test",
                outcome="collected",
            ),
        ),
    )


def _item():
    content = "version one"

    return KnowledgeItem(
        knowledge_id="knowledge-1",
        source_id="source-1",
        source_type=KnowledgeSourceType.DOCUMENT,
        source_reference="ref:source-1",
        collected_at=NOW,
        content_hash=_hash(content),
        provenance=_provenance(content),
        trust=_trust(),
        status=KnowledgeStatus.COLLECTED,
        version=1,
        content=content,
        created_at=NOW,
        updated_at=NOW,
    )


def test_missing_provenance_fails_closed():
    result = ProvenanceValidator().validate(
        None
    )

    assert result.valid is False
    assert (
        ProvenanceFailureCode.MISSING
        in result.failures
    )


def test_provenance_requires_collection_stage():
    content = "candidate"

    provenance = KnowledgeProvenance(
        source_id="source-1",
        source_type=KnowledgeSourceType.DOCUMENT,
        source_reference="ref:source-1",
        collected_at=NOW,
        content_hash=_hash(content),
        trust=_trust(),
        stages=(
            ProcessingStageRecord(
                stage=ProcessingStage.FILTERED,
                timestamp=NOW,
                actor_id="filter.test",
                outcome="filtered",
            ),
        ),
    )

    result = ProvenanceValidator().validate(
        provenance
    )

    assert result.valid is False
    assert (
        ProvenanceFailureCode.COLLECTION_STAGE_MISSING
        in result.failures
    )


def test_candidate_cannot_jump_directly_to_approved():
    item = _item()

    with pytest.raises(
        KnowledgeLifecycleError
    ):
        KnowledgeLifecycle().transition(
            item,
            target=KnowledgeStatus.APPROVED,
            actor_id="approval.test",
            now=NOW + timedelta(seconds=1),
            approval_reference="approval-1",
        )


def test_explicit_evaluation_and_approval_path():
    lifecycle = KnowledgeLifecycle()
    item = _item()

    filtered = lifecycle.transition(
        item,
        target=KnowledgeStatus.FILTERED,
        actor_id="filter",
        now=NOW + timedelta(seconds=1),
    )

    normalized = lifecycle.transition(
        filtered,
        target=KnowledgeStatus.NORMALIZED,
        actor_id="normalizer",
        now=NOW + timedelta(seconds=2),
    )

    candidate = lifecycle.transition(
        normalized,
        target=KnowledgeStatus.CANDIDATE,
        actor_id="candidate.builder",
        now=NOW + timedelta(seconds=3),
    )

    evaluated = lifecycle.transition(
        candidate,
        target=KnowledgeStatus.EVALUATED,
        actor_id="evaluation.engine",
        now=NOW + timedelta(seconds=4),
        evaluation_reference="eval-1",
    )

    with pytest.raises(
        KnowledgeLifecycleError
    ):
        lifecycle.transition(
            evaluated,
            target=KnowledgeStatus.APPROVED,
            actor_id="approval.gate",
            now=NOW + timedelta(seconds=5),
        )

    approved = lifecycle.transition(
        evaluated,
        target=KnowledgeStatus.APPROVED,
        actor_id="approval.gate",
        now=NOW + timedelta(seconds=5),
        approval_reference="approval-1",
    )

    assert approved.status is KnowledgeStatus.APPROVED
    assert approved.approval_reference == "approval-1"


def test_approved_knowledge_is_revocable():
    lifecycle = KnowledgeLifecycle()

    item = KnowledgeItem(
        **{
            **{
                field: getattr(_item(), field)
                for field in _item().__dataclass_fields__
            },
            "status": KnowledgeStatus.APPROVED,
            "evaluation_reference": "eval-1",
            "approval_reference": "approval-1",
        }
    )

    revoked = lifecycle.transition(
        item,
        target=KnowledgeStatus.REVOKED,
        actor_id="knowledge.admin",
        now=NOW + timedelta(seconds=10),
        revocation_reference="revoke-1",
    )

    assert revoked.status is KnowledgeStatus.REVOKED


def test_new_content_creates_new_version_without_overwrite():
    current = _item()
    new_content = "version two"

    new_version = KnowledgeVersionBuilder().next_version(
        current,
        content=new_content,
        content_hash=_hash(new_content),
        provenance=_provenance(
            new_content,
            collected_at=NOW + timedelta(minutes=1),
        ),
        trust=_trust(),
        now=NOW + timedelta(minutes=1),
    )

    assert current.version == 1
    assert current.content == "version one"

    assert new_version.version == 2
    assert new_version.supersedes_version == 1
    assert new_version.status is KnowledgeStatus.COLLECTED
    assert new_version.approval_reference is None


def test_identical_content_does_not_create_version():
    current = _item()

    with pytest.raises(ValueError):
        KnowledgeVersionBuilder().next_version(
            current,
            content=current.content,
            content_hash=current.content_hash,
            provenance=current.provenance,
            trust=current.trust,
            now=NOW + timedelta(minutes=1),
        )


def test_source_reputation_is_versioned():
    registry = InMemorySourceReputationRegistry()

    registry.insert(
        SourceReputationRecord(
            source_id="source-1",
            version=1,
            trust=_trust(0.7),
            created_at=NOW,
        )
    )

    registry.insert(
        SourceReputationRecord(
            source_id="source-1",
            version=2,
            trust=_trust(0.9),
            created_at=NOW + timedelta(minutes=1),
            supersedes_version=1,
        )
    )

    assert registry.latest("source-1").version == 2
    assert (
        registry.get_version(
            "source-1",
            1,
        )
        is not None
    )
