"""Security-gated knowledge evaluation service."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from interfaces.security import (
    AuthorizationResult,
    RequestIdentity,
    SecurityRequest,
)
from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeStatus,
)
from knowledge.contracts.lifecycle import KnowledgeLifecycle
from knowledge.evaluation.contracts import KnowledgeEvaluation
from knowledge.evaluation.engine import KnowledgeEvaluationEngine
from knowledge.policy.actions import KNOWLEDGE_EVALUATE
from knowledge.storage.store import KnowledgeStore


class AuthorizationBoundary(Protocol):
    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        ...


class KnowledgeEvaluationStatus(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    NOT_FOUND = "not_found"
    INVALID_STATE = "invalid_state"


@dataclass(frozen=True, slots=True)
class AuthorizedKnowledgeEvaluationResult:
    status: KnowledgeEvaluationStatus
    item: KnowledgeItem | None
    evaluation: KnowledgeEvaluation | None
    reason: str


class AuthorizedKnowledgeEvaluationService:
    """Evaluate candidates without granting approval authority."""

    def __init__(
        self,
        *,
        store: KnowledgeStore,
        engine: KnowledgeEvaluationEngine,
        authorizer: AuthorizationBoundary,
    ) -> None:
        self._store = store
        self._engine = engine
        self._authorizer = authorizer
        self._lifecycle = KnowledgeLifecycle()

    def evaluate(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        knowledge_id: str,
        version: int,
        evaluation_id: str,
        now: datetime,
    ) -> AuthorizedKnowledgeEvaluationResult:
        authorization = self._authorizer.authorize(
            SecurityRequest(
                request_id=request_id,
                identity=identity,
                action_name=KNOWLEDGE_EVALUATE,
            )
        )

        if not authorization.allowed:
            return AuthorizedKnowledgeEvaluationResult(
                status=KnowledgeEvaluationStatus.DENIED,
                item=None,
                evaluation=None,
                reason="Knowledge evaluation denied by security.",
            )

        item = self._store.get_version(
            knowledge_id,
            version,
        )

        if item is None:
            return AuthorizedKnowledgeEvaluationResult(
                status=KnowledgeEvaluationStatus.NOT_FOUND,
                item=None,
                evaluation=None,
                reason="Knowledge candidate not found.",
            )

        if item.status is not KnowledgeStatus.CANDIDATE:
            return AuthorizedKnowledgeEvaluationResult(
                status=KnowledgeEvaluationStatus.INVALID_STATE,
                item=item,
                evaluation=None,
                reason="Knowledge evaluation requires CANDIDATE state.",
            )

        evaluation = self._engine.evaluate(
            item,
            evaluation_id=evaluation_id,
            now=now,
        )

        evaluated = self._lifecycle.transition(
            item,
            target=KnowledgeStatus.EVALUATED,
            actor_id=identity.principal_id,
            now=now,
            evaluation_reference=evaluation.evaluation_id,
            outcome="authorized_knowledge_evaluation",
        )

        self._store.update_lifecycle(
            evaluated
        )

        return AuthorizedKnowledgeEvaluationResult(
            status=KnowledgeEvaluationStatus.SUCCESS,
            item=evaluated,
            evaluation=evaluation,
            reason="Knowledge candidate evaluated.",
        )
