"""PHASE 15 evaluation and explicit approval tests."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from knowledge.collectors.mock import MockKnowledgeCollector
from knowledge.contracts.collection import CollectionRequest
from knowledge.contracts.knowledge import (
    KnowledgeSourceType,
    KnowledgeStatus,
    SourceTrustLevel,
    SourceTrustMetadata,
)
from knowledge.contracts.lifecycle import KnowledgeLifecycle
from knowledge.evaluation.contracts import EvaluationDecision
from knowledge.evaluation.engine import KnowledgeEvaluationEngine
from knowledge.filtering.content import KnowledgeContentFilter
from knowledge.normalization.pipeline import KnowledgeNormalizer
from knowledge.policy.approval import (
    KnowledgeApprovalService,
    KnowledgeApprovalStatus,
)
from knowledge.policy.limits import KnowledgeResourceLimits
from knowledge.storage.integrity import InMemoryContentHashIndex

NOW = datetime(2026, 10, 3, 2, 0, tzinfo=UTC)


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


def _candidate(
    *,
    trust_level=SourceTrustLevel.MEDIUM,
):
    collector = MockKnowledgeCollector(
        collector_id="collector.mock",
        contents=("Stable knowledge candidate.",),
        limits=KnowledgeResourceLimits(),
    )

    item = collector.collect(
        CollectionRequest(
            request_id="collect-eval",
            source_id="source-eval",
            source_type=KnowledgeSourceType.TEST,
            source_reference="test:evaluation",
        ),
        now=NOW,
    ).items[0]

    trust = SourceTrustMetadata(
        level=trust_level,
        reputation_score=(
            0.8
            if trust_level
            not in {
                SourceTrustLevel.UNKNOWN,
                SourceTrustLevel.LOW,
            }
            else None
        ),
        assessor_id=(
            "reputation.engine"
            if trust_level
            not in {
                SourceTrustLevel.UNKNOWN,
                SourceTrustLevel.LOW,
            }
            else None
        ),
        assessed_at=(
            NOW
            if trust_level
            not in {
                SourceTrustLevel.UNKNOWN,
                SourceTrustLevel.LOW,
            }
            else None
        ),
    )

    item = replace(
        item,
        trust=trust,
        provenance=replace(
            item.provenance,
            trust=trust,
        ),
    )

    filtered = KnowledgeContentFilter(
        limits=KnowledgeResourceLimits(),
        hash_index=InMemoryContentHashIndex(),
    ).process(
        item,
        now=NOW + timedelta(seconds=1),
    ).item

    normalized = KnowledgeNormalizer().normalize(
        filtered,
        now=NOW + timedelta(seconds=2),
    )

    return KnowledgeLifecycle().transition(
        normalized,
        target=KnowledgeStatus.CANDIDATE,
        actor_id="candidate.builder",
        now=NOW + timedelta(seconds=3),
    )


def _evaluated_pass():
    candidate = _candidate()

    evaluation = KnowledgeEvaluationEngine().evaluate(
        candidate,
        evaluation_id="eval-1",
        now=NOW + timedelta(seconds=4),
    )

    evaluated = KnowledgeLifecycle().transition(
        candidate,
        target=KnowledgeStatus.EVALUATED,
        actor_id="knowledge.evaluator",
        now=NOW + timedelta(seconds=4),
        evaluation_reference=evaluation.evaluation_id,
    )

    return evaluated, evaluation


def test_deterministic_evaluation_pass():
    evaluation = KnowledgeEvaluationEngine().evaluate(
        _candidate(),
        evaluation_id="eval-pass",
        now=NOW + timedelta(seconds=4),
    )

    assert evaluation.decision is EvaluationDecision.PASS
    assert evaluation.score == 1.0


def test_low_trust_requires_review():
    evaluation = KnowledgeEvaluationEngine().evaluate(
        _candidate(
            trust_level=SourceTrustLevel.UNKNOWN,
        ),
        evaluation_id="eval-review",
        now=NOW + timedelta(seconds=4),
    )

    assert evaluation.decision is EvaluationDecision.NEEDS_REVIEW


def test_integrity_failure_fails_evaluation():
    candidate = _candidate()

    tampered = replace(
        candidate,
        content="Tampered candidate content.",
    )

    evaluation = KnowledgeEvaluationEngine().evaluate(
        tampered,
        evaluation_id="eval-fail",
        now=NOW + timedelta(seconds=4),
    )

    assert evaluation.decision is EvaluationDecision.FAIL


def test_candidate_cannot_approve_directly():
    result = KnowledgeApprovalService(
        authorizer=AllowAuthorizer(),
    ).approve(
        _candidate(),
        evaluation=KnowledgeEvaluationEngine().evaluate(
            _candidate(),
            evaluation_id="eval-direct",
            now=NOW + timedelta(seconds=4),
        ),
        request_id="approve-direct",
        identity=RequestIdentity(
            principal_id="user-1",
            identity_type=IdentityType.USER,
            permission_level=PermissionLevel.SENSITIVE,
        ),
        approval_id="approval-1",
        now=NOW + timedelta(seconds=5),
    )

    assert result.status is KnowledgeApprovalStatus.DENIED


def test_needs_review_cannot_auto_approve():
    candidate = _candidate(
        trust_level=SourceTrustLevel.UNKNOWN,
    )

    evaluation = KnowledgeEvaluationEngine().evaluate(
        candidate,
        evaluation_id="eval-review",
        now=NOW + timedelta(seconds=4),
    )

    evaluated = KnowledgeLifecycle().transition(
        candidate,
        target=KnowledgeStatus.EVALUATED,
        actor_id="knowledge.evaluator",
        now=NOW + timedelta(seconds=4),
        evaluation_reference=evaluation.evaluation_id,
    )

    result = KnowledgeApprovalService(
        authorizer=AllowAuthorizer(),
    ).approve(
        evaluated,
        evaluation=evaluation,
        request_id="approve-review",
        identity=RequestIdentity(
            principal_id="user-1",
            identity_type=IdentityType.USER,
            permission_level=PermissionLevel.SENSITIVE,
        ),
        approval_id="approval-review",
        now=NOW + timedelta(seconds=5),
    )

    assert result.status is KnowledgeApprovalStatus.DENIED


def test_security_denial_blocks_approval():
    item, evaluation = _evaluated_pass()

    result = KnowledgeApprovalService(
        authorizer=DenyAuthorizer(),
    ).approve(
        item,
        evaluation=evaluation,
        request_id="approve-denied",
        identity=RequestIdentity(
            principal_id="user-1",
            identity_type=IdentityType.USER,
            permission_level=PermissionLevel.SENSITIVE,
        ),
        approval_id="approval-denied",
        now=NOW + timedelta(seconds=5),
    )

    assert result.status is KnowledgeApprovalStatus.DENIED


def test_ai_provider_cannot_approve_knowledge():
    item, evaluation = _evaluated_pass()

    result = KnowledgeApprovalService(
        authorizer=AllowAuthorizer(),
    ).approve(
        item,
        evaluation=evaluation,
        request_id="approve-ai",
        identity=RequestIdentity(
            principal_id="provider-1",
            identity_type=IdentityType.AI_PROVIDER,
            permission_level=PermissionLevel.ADMIN,
        ),
        approval_id="approval-ai",
        now=NOW + timedelta(seconds=5),
    )

    assert result.status is KnowledgeApprovalStatus.DENIED


def test_explicit_approval_promotes_evaluated_knowledge():
    item, evaluation = _evaluated_pass()

    result = KnowledgeApprovalService(
        authorizer=AllowAuthorizer(),
    ).approve(
        item,
        evaluation=evaluation,
        request_id="approve-1",
        identity=RequestIdentity(
            principal_id="user-1",
            identity_type=IdentityType.USER,
            permission_level=PermissionLevel.SENSITIVE,
        ),
        approval_id="approval-1",
        now=NOW + timedelta(seconds=5),
    )

    assert result.status is KnowledgeApprovalStatus.APPROVED
    assert result.item is not None
    assert result.item.status is KnowledgeStatus.APPROVED
    assert result.item.approval_reference == "approval-1"
