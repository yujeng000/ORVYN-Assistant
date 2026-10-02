"""Explicit authorization-gated knowledge approval."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from interfaces.security import (
    AuthorizationResult,
    IdentityType,
    RequestIdentity,
    SecurityRequest,
)
from knowledge.contracts.knowledge import KnowledgeItem, KnowledgeStatus
from knowledge.contracts.lifecycle import KnowledgeLifecycle
from knowledge.evaluation.contracts import (
    EvaluationDecision,
    KnowledgeEvaluation,
)
from knowledge.policy.actions import KNOWLEDGE_APPROVE


class AuthorizationBoundary(Protocol):
    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        ...


class KnowledgeApprovalStatus(StrEnum):
    APPROVED = "approved"
    DENIED = "denied"


@dataclass(frozen=True, slots=True)
class KnowledgeApprovalResult:
    status: KnowledgeApprovalStatus
    item: KnowledgeItem | None
    reason: str


class KnowledgeApprovalService:
    """Approval never originates from an AI provider."""

    def __init__(
        self,
        *,
        authorizer: AuthorizationBoundary,
    ) -> None:
        self._authorizer = authorizer
        self._lifecycle = KnowledgeLifecycle()

    def approve(
        self,
        item: KnowledgeItem,
        *,
        evaluation: KnowledgeEvaluation,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        now: datetime,
    ) -> KnowledgeApprovalResult:
        if identity.identity_type is IdentityType.AI_PROVIDER:
            return self._deny("AI providers cannot approve knowledge.")

        if item.status is not KnowledgeStatus.EVALUATED:
            return self._deny("Knowledge is not in EVALUATED state.")

        if evaluation.decision is not EvaluationDecision.PASS:
            return self._deny("Only PASS evaluation can enter approval.")

        if evaluation.knowledge_id != item.knowledge_id:
            return self._deny("Evaluation knowledge_id mismatch.")

        if evaluation.knowledge_version != item.version:
            return self._deny("Evaluation knowledge version mismatch.")

        if item.evaluation_reference != evaluation.evaluation_id:
            return self._deny("Evaluation reference mismatch.")

        if approval_id is None or not approval_id.strip():
            return self._deny("Explicit approval_id is required.")

        authorization = self._authorizer.authorize(
            SecurityRequest(
                request_id=request_id,
                identity=identity,
                action_name=KNOWLEDGE_APPROVE,
                approval_id=approval_id,
            )
        )

        if not authorization.allowed:
            return self._deny("Knowledge approval denied by security.")

        approved = self._lifecycle.transition(
            item,
            target=KnowledgeStatus.APPROVED,
            actor_id=identity.principal_id,
            now=now,
            approval_reference=approval_id,
            outcome="explicit_security_approval",
        )

        return KnowledgeApprovalResult(
            status=KnowledgeApprovalStatus.APPROVED,
            item=approved,
            reason="Knowledge approved through explicit security gate.",
        )

    @staticmethod
    def _deny(
        reason: str,
    ) -> KnowledgeApprovalResult:
        return KnowledgeApprovalResult(
            status=KnowledgeApprovalStatus.DENIED,
            item=None,
            reason=reason,
        )
