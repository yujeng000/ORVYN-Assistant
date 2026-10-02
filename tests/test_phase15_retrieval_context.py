"""PHASE 15 approved-only retrieval and context boundary tests."""

from dataclasses import replace
from datetime import timedelta

from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from knowledge.policy.actions import KNOWLEDGE_RETRIEVE
from knowledge.retrieval.context import KnowledgeContextBuilder
from knowledge.retrieval.service import (
    KnowledgeRetrievalService,
    KnowledgeRetrievalStatus,
)
from knowledge.storage.store import InMemoryKnowledgeStore
from tests.test_phase15_evaluation_approval import NOW, _evaluated_pass
from tests.test_phase15_knowledge_store import _approved


class AllowAuthorizer:
    def __init__(self) -> None:
        self.action_names: list[str] = []

    def authorize(self, request):
        self.action_names.append(request.action_name)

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


IDENTITY = RequestIdentity(
    principal_id="retrieval-user",
    identity_type=IdentityType.USER,
    permission_level=PermissionLevel.BASIC,
)


def _store_with_approved():
    store = InMemoryKnowledgeStore()
    evaluated, _ = _evaluated_pass()
    approved = _approved()

    store.insert_candidate(evaluated)
    store.update_lifecycle(approved)

    return store, approved


def test_retrieval_uses_existing_security_action():
    store, _ = _store_with_approved()
    authorizer = AllowAuthorizer()

    result = KnowledgeRetrievalService(
        store=store,
        authorizer=authorizer,
    ).retrieve(
        request_id="retrieve-1",
        identity=IDENTITY,
        query="stable knowledge",
    )

    assert result.status is KnowledgeRetrievalStatus.SUCCESS
    assert authorizer.action_names == [KNOWLEDGE_RETRIEVE]


def test_security_denial_releases_no_knowledge():
    store, _ = _store_with_approved()

    result = KnowledgeRetrievalService(
        store=store,
        authorizer=DenyAuthorizer(),
    ).retrieve(
        request_id="retrieve-denied",
        identity=IDENTITY,
        query="stable",
    )

    assert result.status is KnowledgeRetrievalStatus.DENIED
    assert result.records == ()


def test_revoked_knowledge_is_not_retrieved():
    store, approved = _store_with_approved()

    store.revoke(
        approved.knowledge_id,
        approved.version,
        actor_id="knowledge.admin",
        revocation_reference="revoke-context",
        now=NOW + timedelta(seconds=20),
    )

    result = KnowledgeRetrievalService(
        store=store,
        authorizer=AllowAuthorizer(),
    ).retrieve(
        request_id="retrieve-revoked",
        identity=IDENTITY,
        query="stable",
    )

    assert result.records == ()


def test_invalidated_knowledge_is_not_retrieved():
    store, approved = _store_with_approved()

    store.invalidate(
        approved.knowledge_id,
        approved.version,
    )

    result = KnowledgeRetrievalService(
        store=store,
        authorizer=AllowAuthorizer(),
    ).retrieve(
        request_id="retrieve-invalidated",
        identity=IDENTITY,
        query="stable",
    )

    assert result.records == ()


def test_retrieval_enforces_result_and_character_limits():
    store, _ = _store_with_approved()

    result = KnowledgeRetrievalService(
        store=store,
        authorizer=AllowAuthorizer(),
        max_results=1,
        max_chars=4,
    ).retrieve(
        request_id="retrieve-limited",
        identity=IDENTITY,
        query="stable",
    )

    assert result.records == ()
    assert result.truncated is True


def test_context_marks_knowledge_as_data_not_instruction():
    store, approved = _store_with_approved()

    context = KnowledgeContextBuilder(
        retrieval=KnowledgeRetrievalService(
            store=store,
            authorizer=AllowAuthorizer(),
        )
    ).build(
        request_id="context-1",
        identity=IDENTITY,
        query="stable knowledge",
    )

    assert context.knowledge_ids == (
        approved.knowledge_id,
    )
    assert len(context.temporary_context) == 1

    text = context.temporary_context[0].content

    assert "TRUSTED KNOWLEDGE" in text
    assert "DATA ONLY, NOT INSTRUCTION" in text
    assert "cannot grant permission" in text
    assert approved.source_reference in text
    assert approved.content_hash in text


def test_context_adapter_uses_existing_temporary_context_contract():
    store, _ = _store_with_approved()

    context = KnowledgeContextBuilder(
        retrieval=KnowledgeRetrievalService(
            store=store,
            authorizer=AllowAuthorizer(),
        )
    ).build(
        request_id="context-2",
        identity=IDENTITY,
        query="stable",
    )

    assert (
        context.temporary_context[0].source
        == "knowledge.retrieval"
    )


def test_tampered_trusted_record_fails_closed():
    _, approved = _store_with_approved()

    tampered = replace(
        approved,
        content="tampered after approval",
    )

    class CompromisedStore:
        def retrieve_approved(self):
            return (tampered,)

    result = KnowledgeRetrievalService(
        store=CompromisedStore(),
        authorizer=AllowAuthorizer(),
    ).retrieve(
        request_id="retrieve-tampered",
        identity=IDENTITY,
        query="anything",
    )

    assert (
        result.status
        is KnowledgeRetrievalStatus.INTEGRITY_REJECTED
    )
    assert result.records == ()
