"""PHASE 15 typed knowledge contract tests."""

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

NOW = datetime(
    2026,
    10,
    3,
    0,
    30,
    tzinfo=UTC,
)


def _hash(
    content: str,
) -> str:
    return hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()


def _trust():
    return SourceTrustMetadata(
        level=SourceTrustLevel.MEDIUM,
        reputation_score=0.7,
        assessor_id="reputation.engine",
        assessed_at=NOW,
        reasons=("known source history",),
    )


def _provenance(
    content="knowledge content",
):
    digest = _hash(content)

    return KnowledgeProvenance(
        source_id="source-1",
        source_type=KnowledgeSourceType.DOCUMENT,
        source_reference="ref:document-1",
        collected_at=NOW,
        content_hash=digest,
        trust=_trust(),
        stages=(
            ProcessingStageRecord(
                stage=ProcessingStage.COLLECTED,
                timestamp=NOW,
                actor_id="collector.test",
                outcome="collected",
            ),
        ),
    )


def _item(
    *,
    status=KnowledgeStatus.COLLECTED,
    evaluation_reference=None,
    approval_reference=None,
    revocation_reference=None,
):
    content = "knowledge content"
    provenance = _provenance(content)

    return KnowledgeItem(
        knowledge_id="knowledge-1",
        source_id="source-1",
        source_type=KnowledgeSourceType.DOCUMENT,
        source_reference="ref:document-1",
        collected_at=NOW,
        content_hash=_hash(content),
        provenance=provenance,
        trust=_trust(),
        status=status,
        version=1,
        content=content,
        created_at=NOW,
        updated_at=NOW,
        evaluation_reference=evaluation_reference,
        approval_reference=approval_reference,
        revocation_reference=revocation_reference,
    )


def test_required_lifecycle_states_exist():
    assert {
        item.value
        for item in KnowledgeStatus
    } == {
        "collected",
        "filtered",
        "quarantined",
        "normalized",
        "candidate",
        "evaluated",
        "approved",
        "rejected",
        "revoked",
    }


def test_valid_collected_knowledge_contract():
    item = _item()

    assert item.version == 1
    assert item.status is KnowledgeStatus.COLLECTED
    assert item.provenance.content_hash == item.content_hash


def test_content_hash_requires_sha256_shape():
    with pytest.raises(ValueError):
        KnowledgeProvenance(
            source_id="source-1",
            source_type=KnowledgeSourceType.DOCUMENT,
            source_reference="ref:document",
            collected_at=NOW,
            content_hash="not-a-sha256",
            trust=_trust(),
            stages=(),
        )


def test_provenance_hash_must_match_knowledge_hash():
    content = "knowledge content"
    provenance = _provenance(
        "different content"
    )

    with pytest.raises(ValueError):
        KnowledgeItem(
            knowledge_id="knowledge-1",
            source_id="source-1",
            source_type=KnowledgeSourceType.DOCUMENT,
            source_reference="ref:document-1",
            collected_at=NOW,
            content_hash=_hash(content),
            provenance=provenance,
            trust=_trust(),
            status=KnowledgeStatus.COLLECTED,
            version=1,
            content=content,
            created_at=NOW,
            updated_at=NOW,
        )


def test_approved_contract_requires_explicit_references():
    with pytest.raises(ValueError):
        _item(
            status=KnowledgeStatus.APPROVED,
        )

    approved = _item(
        status=KnowledgeStatus.APPROVED,
        evaluation_reference="eval-1",
        approval_reference="approval-1",
    )

    assert approved.status is KnowledgeStatus.APPROVED


def test_revoked_contract_requires_revocation_reference():
    with pytest.raises(ValueError):
        _item(
            status=KnowledgeStatus.REVOKED,
            evaluation_reference="eval-1",
            approval_reference="approval-1",
        )


def test_provenance_stages_must_be_chronological():
    content = "knowledge content"
    digest = _hash(content)

    with pytest.raises(ValueError):
        KnowledgeProvenance(
            source_id="source-1",
            source_type=KnowledgeSourceType.DOCUMENT,
            source_reference="ref:document-1",
            collected_at=NOW,
            content_hash=digest,
            trust=_trust(),
            stages=(
                ProcessingStageRecord(
                    stage=ProcessingStage.COLLECTED,
                    timestamp=NOW + timedelta(seconds=5),
                    actor_id="collector",
                    outcome="collected",
                ),
                ProcessingStageRecord(
                    stage=ProcessingStage.FILTERED,
                    timestamp=NOW + timedelta(seconds=1),
                    actor_id="filter",
                    outcome="filtered",
                ),
            ),
        )
