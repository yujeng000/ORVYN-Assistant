"""PHASE 15 destructive knowledge actions remain security-gated."""

from datetime import timedelta

from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from knowledge.storage.service import (
    KnowledgeManagementService,
    KnowledgeManagementStatus,
)
from knowledge.storage.store import InMemoryKnowledgeStore
from tests.test_phase15_evaluation_approval import NOW, _evaluated_pass
from tests.test_phase15_knowledge_store import _approved


class AllowAuthorizer:
    def authorize(self, request):
        return AuthorizationResult(
            decision=AuthorizationDecision.ALLOW,
            reason="test allow",
        )


class DenyAuthorizer:
    def authorize(self, request):
        return AuthorizationResult(
            decision=AuthorizationDecision.DENY,
            reason="test deny",
        )


def _store():
    store = InMemoryKnowledgeStore()
    evaluated, _ = _evaluated_pass()
    approved = _approved()

    store.insert_candidate(evaluated)
    store.update_lifecycle(approved)

    return store, approved


def test_policy_denial_blocks_revocation():
    store, approved = _store()

    result = KnowledgeManagementService(
        store=store,
        authorizer=DenyAuthorizer(),
    ).revoke(
        request_id="revoke-denied",
        identity=RequestIdentity(
            principal_id="user-1",
            identity_type=IdentityType.USER,
            permission_level=PermissionLevel.SENSITIVE,
        ),
        approval_id="approval-security",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
        revocation_reference="revocation-1",
        now=NOW + timedelta(seconds=30),
    )

    assert result.status is KnowledgeManagementStatus.DENIED
    assert store.retrieve_approved() == (approved,)


def test_ai_provider_cannot_revoke_even_with_allowing_boundary():
    store, approved = _store()

    result = KnowledgeManagementService(
        store=store,
        authorizer=AllowAuthorizer(),
    ).revoke(
        request_id="revoke-ai",
        identity=RequestIdentity(
            principal_id="provider-1",
            identity_type=IdentityType.AI_PROVIDER,
            permission_level=PermissionLevel.ADMIN,
        ),
        approval_id="approval-security",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
        revocation_reference="revocation-ai",
        now=NOW + timedelta(seconds=30),
    )

    assert result.status is KnowledgeManagementStatus.DENIED
    assert store.retrieve_approved() == (approved,)


def test_authorized_revocation_removes_knowledge_from_retrieval():
    store, approved = _store()

    result = KnowledgeManagementService(
        store=store,
        authorizer=AllowAuthorizer(),
    ).revoke(
        request_id="revoke-ok",
        identity=RequestIdentity(
            principal_id="user-1",
            identity_type=IdentityType.USER,
            permission_level=PermissionLevel.SENSITIVE,
        ),
        approval_id="approval-security",
        knowledge_id=approved.knowledge_id,
        version=approved.version,
        revocation_reference="revocation-ok",
        now=NOW + timedelta(seconds=30),
    )

    assert result.status is KnowledgeManagementStatus.SUCCESS
    assert store.retrieve_approved() == ()
