"""Fail-closed PHASE 15 storage foundation tests."""

from dataclasses import replace
from datetime import timedelta
from typing import cast

import pytest

from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
    SecurityRequest,
)
from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeStatus,
    SourceTrustLevel,
    SourceTrustMetadata,
)
from knowledge.contracts.lifecycle import KnowledgeLifecycle
from knowledge.storage.integrity import (
    InMemoryContentHashIndex,
    content_sha256,
)
from knowledge.storage.service import (
    KnowledgeManagementService,
    KnowledgeManagementStatus,
)
from knowledge.storage.store import (
    InMemoryKnowledgeStore,
    KnowledgePersistenceError,
    KnowledgePersistenceState,
)
from tests.test_phase15_evaluation_approval import NOW
from tests.test_phase15_evaluation_approval import _candidate as _legacy_candidate
from tests.test_phase15_evaluation_approval import (
    _evaluated_pass as _legacy_evaluated_pass,
)
from tests.test_phase15_knowledge_store import _approved as _legacy_approved


def _candidate() -> KnowledgeItem:
    return cast(KnowledgeItem, _legacy_candidate())  # type: ignore[no-untyped-call]


def _evaluated_pass() -> tuple[KnowledgeItem, object]:
    evaluated, evaluation = _legacy_evaluated_pass()  # type: ignore[no-untyped-call]
    return cast(KnowledgeItem, evaluated), evaluation


def _approved() -> KnowledgeItem:
    return cast(KnowledgeItem, _legacy_approved())  # type: ignore[no-untyped-call]


class AllowAuthorizer:
    def authorize(self, request: SecurityRequest) -> AuthorizationResult:
        return AuthorizationResult(
            decision=AuthorizationDecision.ALLOW,
            reason="test allow",
        )


class RecordingAuthorizer:
    def __init__(self) -> None:
        self.action_names: list[str] = []

    def authorize(self, request: SecurityRequest) -> AuthorizationResult:
        self.action_names.append(request.action_name)
        return AuthorizationResult(
            decision=AuthorizationDecision.ALLOW,
            reason="test allow",
        )


class MalformedAuthorizer:
    def authorize(self, request: SecurityRequest) -> object:
        return object()


class DenyAuthorizer:
    def authorize(self, request: SecurityRequest) -> AuthorizationResult:
        return AuthorizationResult(
            decision=AuthorizationDecision.DENY,
            reason="test deny",
        )


def _identity(
    identity_type: IdentityType = IdentityType.USER,
) -> RequestIdentity:
    return RequestIdentity(
        principal_id="user-storage",
        identity_type=identity_type,
        permission_level=PermissionLevel.SENSITIVE,
    )


def _approved_store() -> tuple[InMemoryKnowledgeStore, KnowledgeItem]:
    store = InMemoryKnowledgeStore()
    evaluated, _ = _evaluated_pass()
    approved = _approved()
    store.insert_candidate(evaluated)
    store.update_lifecycle(approved)
    return store, approved


def test_content_hash_is_exact_utf8_without_normalization() -> None:
    assert content_sha256("abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert content_sha256(" ALCYONE\n") != content_sha256("ALCYONE")
    assert content_sha256("é") == content_sha256("é")


def test_content_hash_index_validates_and_registers_hashes() -> None:
    index = InMemoryContentHashIndex()
    digest = content_sha256("stable")

    assert not index.contains(digest)
    assert index.register(digest)
    assert not index.register(digest)
    assert index.contains(digest)

    with pytest.raises(ValueError, match="lowercase SHA-256"):
        index.contains(digest.upper())
    with pytest.raises(ValueError, match="lowercase SHA-256"):
        index.register("not-a-hash")


def test_store_rejects_hash_mismatch_and_approved_insert() -> None:
    candidate = _candidate()
    tampered = replace(candidate, content="Tampered content.")

    with pytest.raises(KnowledgePersistenceError, match="hash mismatch"):
        InMemoryKnowledgeStore().insert_candidate(tampered)

    with pytest.raises(
        KnowledgePersistenceError,
        match="pre-approval",
    ):
        InMemoryKnowledgeStore().insert_candidate(_approved())


def test_lifecycle_update_rejects_identity_and_transition_changes() -> None:
    store = InMemoryKnowledgeStore()
    candidate = _candidate()
    store.insert_candidate(candidate)

    evaluated = KnowledgeLifecycle().transition(
        candidate,
        target=KnowledgeStatus.EVALUATED,
        actor_id="evaluation.test",
        now=NOW + timedelta(seconds=4),
        evaluation_reference="eval-foundation",
    )
    changed_trust = SourceTrustMetadata(level=SourceTrustLevel.HIGH)
    changed = replace(
        evaluated,
        trust=changed_trust,
        provenance=replace(evaluated.provenance, trust=changed_trust),
    )
    with pytest.raises(
        KnowledgePersistenceError,
        match="immutable",
    ):
        store.update_lifecycle(changed)

    approved = replace(
        candidate,
        status=KnowledgeStatus.APPROVED,
        evaluation_reference="eval-foundation",
        approval_reference="approval-foundation",
    )
    with pytest.raises(
        KnowledgePersistenceError,
        match="invalid knowledge lifecycle",
    ):
        store.update_lifecycle(approved)


def test_lifecycle_update_cannot_bypass_stage_reference_or_revoke() -> None:
    store = InMemoryKnowledgeStore()
    candidate = _candidate()
    store.insert_candidate(candidate)

    evaluated_without_reference = replace(
        candidate,
        status=KnowledgeStatus.EVALUATED,
        updated_at=NOW + timedelta(seconds=4),
    )
    with pytest.raises(
        KnowledgePersistenceError,
        match="evaluation_reference",
    ):
        store.update_lifecycle(evaluated_without_reference)

    evaluated_without_stage = replace(
        evaluated_without_reference,
        evaluation_reference="eval-bypass",
    )
    with pytest.raises(
        KnowledgePersistenceError,
        match="changed provenance",
    ):
        store.update_lifecycle(evaluated_without_stage)

    approved_store, approved = _approved_store()
    revoked = KnowledgeLifecycle().transition(
        approved,
        target=KnowledgeStatus.REVOKED,
        actor_id="knowledge.admin",
        now=NOW + timedelta(seconds=6),
        revocation_reference="revoke-bypass",
    )
    with pytest.raises(
        KnowledgePersistenceError,
        match="revoke operation",
    ):
        approved_store.update_lifecycle(revoked)
    assert approved_store.retrieve_approved() == (approved,)


def test_invalidated_knowledge_fails_closed_until_deleted() -> None:
    store, approved = _approved_store()

    assert store.invalidate(approved.knowledge_id, approved.version)
    assert not store.invalidate(approved.knowledge_id, approved.version)
    assert store.get_version(approved.knowledge_id, approved.version) is None
    assert store.retrieve_approved() == ()

    with pytest.raises(
        KnowledgePersistenceError,
        match="inactive knowledge",
    ):
        store.update_lifecycle(approved)

    assert store.delete(approved.knowledge_id, approved.version)
    assert not store.delete(approved.knowledge_id, approved.version)
    metadata = store.list_metadata()
    assert metadata[0].persistence_state is KnowledgePersistenceState.DELETED
    assert not hasattr(metadata[0], "content")

    with pytest.raises(
        KnowledgePersistenceError,
        match="already exists",
    ):
        store.insert_candidate(_evaluated_pass()[0])


def test_delete_rejects_active_candidate_and_evaluated() -> None:
    candidate_store = InMemoryKnowledgeStore()
    candidate = _candidate()
    candidate_store.insert_candidate(candidate)
    with pytest.raises(KnowledgePersistenceError, match="active knowledge"):
        candidate_store.delete(candidate.knowledge_id, candidate.version)

    evaluated_store = InMemoryKnowledgeStore()
    evaluated, _ = _evaluated_pass()
    evaluated_store.insert_candidate(evaluated)
    with pytest.raises(KnowledgePersistenceError, match="active knowledge"):
        evaluated_store.delete(evaluated.knowledge_id, evaluated.version)


def test_revoked_and_rejected_knowledge_can_be_deleted() -> None:
    store, approved = _approved_store()
    revoked = store.revoke(
        approved.knowledge_id,
        approved.version,
        actor_id="knowledge.admin",
        revocation_reference="revoke-foundation",
        now=NOW + timedelta(seconds=6),
    )
    assert revoked.status is KnowledgeStatus.REVOKED
    assert store.delete(revoked.knowledge_id, revoked.version)

    rejected_store = InMemoryKnowledgeStore()
    candidate = _candidate()
    rejected_store.insert_candidate(candidate)
    rejected = KnowledgeLifecycle().transition(
        candidate,
        target=KnowledgeStatus.REJECTED,
        actor_id="knowledge.reviewer",
        now=NOW + timedelta(seconds=4),
    )
    rejected_store.update_lifecycle(rejected)
    assert rejected_store.delete(rejected.knowledge_id, rejected.version)


def test_metadata_is_deterministic_and_content_free() -> None:
    store = InMemoryKnowledgeStore()
    candidate = _candidate()
    later = replace(candidate, knowledge_id="z-knowledge")
    earlier = replace(candidate, knowledge_id="a-knowledge")
    store.insert_candidate(later)
    store.insert_candidate(earlier)

    metadata = store.list_metadata()

    assert [item.knowledge_id for item in metadata] == [
        "a-knowledge",
        "z-knowledge",
    ]
    assert all(not hasattr(item, "content") for item in metadata)
    assert all(
        item.persistence_state is KnowledgePersistenceState.ACTIVE
        for item in metadata
    )


def test_management_requires_approval_and_rejects_ai_provider() -> None:
    store, approved = _approved_store()
    service = KnowledgeManagementService(
        store=store,
        authorizer=AllowAuthorizer(),
    )

    missing_approval = service.invalidate(
        request_id="invalidate-no-approval",
        identity=_identity(),
        approval_id=None,
        knowledge_id=approved.knowledge_id,
        version=approved.version,
    )
    ai_delete = service.delete(
        request_id="delete-ai",
        identity=_identity(IdentityType.AI_PROVIDER),
        approval_id="approval-storage",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
    )

    assert missing_approval.status is KnowledgeManagementStatus.DENIED
    assert ai_delete.status is KnowledgeManagementStatus.DENIED
    assert store.retrieve_approved() == (approved,)


def test_management_reports_not_found_and_invalid_state() -> None:
    store, approved = _approved_store()
    service = KnowledgeManagementService(
        store=store,
        authorizer=AllowAuthorizer(),
    )

    not_found = service.invalidate(
        request_id="invalidate-missing",
        identity=_identity(),
        approval_id="approval-storage",
        knowledge_id="missing",
        version=1,
    )
    invalid_delete = service.delete(
        request_id="delete-active",
        identity=_identity(),
        approval_id="approval-storage",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
    )

    assert not_found.status is KnowledgeManagementStatus.NOT_FOUND
    assert invalid_delete.status is KnowledgeManagementStatus.INVALID_STATE
    assert store.retrieve_approved() == (approved,)


def test_management_invalidate_then_delete_and_denial() -> None:
    store, approved = _approved_store()
    denied = KnowledgeManagementService(
        store=store,
        authorizer=DenyAuthorizer(),
    ).invalidate(
        request_id="invalidate-denied",
        identity=_identity(),
        approval_id="approval-storage",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
    )
    assert denied.status is KnowledgeManagementStatus.DENIED
    assert store.retrieve_approved() == (approved,)

    service = KnowledgeManagementService(
        store=store,
        authorizer=AllowAuthorizer(),
    )
    invalidated = service.invalidate(
        request_id="invalidate-ok",
        identity=_identity(),
        approval_id="approval-storage",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
    )
    deleted = service.delete(
        request_id="delete-ok",
        identity=_identity(),
        approval_id="approval-storage",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
    )
    deleted_again = service.delete(
        request_id="delete-again",
        identity=_identity(),
        approval_id="approval-storage",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
    )

    assert invalidated.status is KnowledgeManagementStatus.SUCCESS
    assert deleted.status is KnowledgeManagementStatus.SUCCESS
    assert deleted_again.status is KnowledgeManagementStatus.NOT_FOUND
    assert store.retrieve_approved() == ()


def test_management_uses_existing_policy_action_ids() -> None:
    store, approved = _approved_store()
    authorizer = RecordingAuthorizer()
    service = KnowledgeManagementService(
        store=store,
        authorizer=authorizer,
    )

    invalidated = service.invalidate(
        request_id="invalidate-action",
        identity=_identity(),
        approval_id="approval-storage",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
    )
    deleted = service.delete(
        request_id="delete-action",
        identity=_identity(),
        approval_id="approval-storage",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
    )

    revoke_store, revoke_approved = _approved_store()
    revoked = KnowledgeManagementService(
        store=revoke_store,
        authorizer=authorizer,
    ).revoke(
        request_id="revoke-action",
        identity=_identity(),
        approval_id="approval-storage",
        knowledge_id=revoke_approved.knowledge_id,
        version=revoke_approved.version,
        revocation_reference="revoke-action",
        now=NOW + timedelta(seconds=30),
    )

    assert invalidated.status is KnowledgeManagementStatus.SUCCESS
    assert deleted.status is KnowledgeManagementStatus.SUCCESS
    assert revoked.status is KnowledgeManagementStatus.SUCCESS
    assert authorizer.action_names == [
        "knowledge.invalidate",
        "knowledge.delete",
        "knowledge.revoke",
    ]


def test_management_malformed_authorizer_result_is_denied() -> None:
    store, approved = _approved_store()
    result = KnowledgeManagementService(
        store=store,
        authorizer=MalformedAuthorizer(),  # type: ignore[arg-type]
    ).invalidate(
        request_id="invalidate-malformed",
        identity=_identity(),
        approval_id="approval-storage",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
    )

    assert result.status is KnowledgeManagementStatus.DENIED
    assert store.retrieve_approved() == (approved,)
