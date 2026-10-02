"""PHASE 15 version-aware knowledge-store tests."""

from dataclasses import replace
from datetime import timedelta

import pytest

from interfaces.security import (
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from knowledge.contracts.knowledge import KnowledgeStatus
from knowledge.contracts.lifecycle import KnowledgeLifecycle
from knowledge.policy.approval import (
    KnowledgeApprovalService,
    KnowledgeApprovalStatus,
)
from knowledge.storage.store import (
    InMemoryKnowledgeStore,
    KnowledgePersistenceError,
    KnowledgePersistenceState,
)
from tests.test_phase15_evaluation_approval import (
    NOW,
    AllowAuthorizer,
    _candidate,
    _evaluated_pass,
)


def _approved():
    evaluated, evaluation = _evaluated_pass()

    result = KnowledgeApprovalService(
        authorizer=AllowAuthorizer(),
    ).approve(
        evaluated,
        evaluation=evaluation,
        request_id="approve-store",
        identity=RequestIdentity(
            principal_id="user-store",
            identity_type=IdentityType.USER,
            permission_level=PermissionLevel.SENSITIVE,
        ),
        approval_id="approval-store",
        now=NOW + timedelta(seconds=5),
    )

    assert result.status is KnowledgeApprovalStatus.APPROVED
    assert result.item is not None

    return result.item


def test_store_candidate_and_get_version():
    store = InMemoryKnowledgeStore()
    candidate = _candidate()

    store.insert_candidate(candidate)

    assert (
        store.get_version(
            candidate.knowledge_id,
            candidate.version,
        )
        == candidate
    )


def test_store_rejects_duplicate_version():
    store = InMemoryKnowledgeStore()
    candidate = _candidate()

    store.insert_candidate(candidate)

    with pytest.raises(KnowledgePersistenceError):
        store.insert_candidate(candidate)


def test_lifecycle_update_can_promote_same_content():
    store = InMemoryKnowledgeStore()
    candidate = _candidate()

    store.insert_candidate(candidate)

    evaluated = KnowledgeLifecycle().transition(
        candidate,
        target=KnowledgeStatus.EVALUATED,
        actor_id="evaluation.test",
        now=NOW + timedelta(seconds=4),
        evaluation_reference="eval-store",
    )

    store.update_lifecycle(evaluated)

    assert (
        store.get_version(
            evaluated.knowledge_id,
            evaluated.version,
        ).status
        is KnowledgeStatus.EVALUATED
    )


def test_only_approved_active_knowledge_is_retrieved():
    store = InMemoryKnowledgeStore()

    approved = _approved()
    candidate = replace(
        _candidate(),
        knowledge_id="candidate-only-k1",
    )

    store.insert_candidate(candidate)

    evaluated, _ = _evaluated_pass()
    store.insert_candidate(evaluated)
    store.update_lifecycle(approved)

    approved_records = store.retrieve_approved()

    assert approved_records == (approved,)


def test_revoked_knowledge_is_excluded_from_retrieval():
    store = InMemoryKnowledgeStore()
    evaluated, _ = _evaluated_pass()
    approved = _approved()

    store.insert_candidate(evaluated)
    store.update_lifecycle(approved)

    revoked = store.revoke(
        approved.knowledge_id,
        approved.version,
        actor_id="knowledge.admin",
        revocation_reference="revoke-1",
        now=NOW + timedelta(seconds=6),
    )

    assert revoked.status is KnowledgeStatus.REVOKED
    assert store.retrieve_approved() == ()


def test_invalidated_knowledge_is_excluded_from_retrieval():
    store = InMemoryKnowledgeStore()
    evaluated, _ = _evaluated_pass()
    approved = _approved()

    store.insert_candidate(evaluated)
    store.update_lifecycle(approved)

    assert store.invalidate(
        approved.knowledge_id,
        approved.version,
    )

    assert store.retrieve_approved() == ()

    metadata = store.list_metadata()

    assert (
        metadata[0].persistence_state
        is KnowledgePersistenceState.INVALIDATED
    )


def test_active_approved_knowledge_cannot_be_deleted():
    store = InMemoryKnowledgeStore()
    evaluated, _ = _evaluated_pass()
    approved = _approved()

    store.insert_candidate(evaluated)
    store.update_lifecycle(approved)

    with pytest.raises(KnowledgePersistenceError):
        store.delete(
            approved.knowledge_id,
            approved.version,
        )


def test_secret_bearing_candidate_is_rejected_before_persistence():
    candidate = _candidate()

    secret_item = candidate.__class__(
        knowledge_id=candidate.knowledge_id,
        source_id=candidate.source_id,
        source_type=candidate.source_type,
        source_reference=candidate.source_reference,
        collected_at=candidate.collected_at,
        content_hash=candidate.content_hash,
        provenance=candidate.provenance,
        trust=candidate.trust,
        status=candidate.status,
        version=candidate.version,
        content="api_key=forbidden-secret-value",
        created_at=candidate.created_at,
        updated_at=candidate.updated_at,
        supersedes_version=candidate.supersedes_version,
        evaluation_reference=candidate.evaluation_reference,
        approval_reference=candidate.approval_reference,
        revocation_reference=candidate.revocation_reference,
    )

    with pytest.raises(KnowledgePersistenceError):
        InMemoryKnowledgeStore().insert_candidate(secret_item)
