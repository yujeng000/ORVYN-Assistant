"""Security-authorized model approval, promotion, rollback, and revocation."""

from datetime import datetime
from typing import Protocol

from interfaces.security import (
    AuthorizationResult,
    IdentityType,
    RequestIdentity,
    SecurityRequest,
)
from knowledge.models.contracts import (
    ModelEvaluation,
    ModelEvaluationDecision,
    ModelPromotionRecord,
    ModelRecord,
)
from knowledge.models.registry import (
    InMemoryModelRegistry,
    ModelRegistryError,
)
from knowledge.policy.actions import (
    MODEL_APPROVE,
    MODEL_PROMOTE,
    MODEL_REVOKE,
    MODEL_ROLLBACK,
)


class AuthorizationBoundary(Protocol):
    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        ...


class ModelLifecycleService:
    def __init__(
        self,
        *,
        registry: InMemoryModelRegistry,
        authorizer: AuthorizationBoundary,
    ) -> None:
        self._registry = registry
        self._authorizer = authorizer

    def approve(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        model_id: str,
        version: int,
        evaluation: ModelEvaluation,
        now: datetime,
    ) -> ModelRecord | None:
        if identity.identity_type is IdentityType.AI_PROVIDER:
            return None

        if evaluation.decision is not ModelEvaluationDecision.PASS:
            return None

        current = self._registry.get(
            model_id,
            version,
        )

        if current is None:
            return None

        if (
            current.evaluation_reference
            != evaluation.evaluation_id
            or current.evaluation_decision
            is not ModelEvaluationDecision.PASS
        ):
            return None

        if not self._authorized(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            action_name=MODEL_APPROVE,
        ):
            return None

        try:
            return self._registry.approve(
                model_id=model_id,
                version=version,
                approval_reference=approval_id or "",
                now=now,
            )
        except ModelRegistryError:
            return None

    def promote(
        self,
        *,
        promotion_id: str,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        model_id: str,
        version: int,
        now: datetime,
    ) -> ModelPromotionRecord | None:
        if identity.identity_type is IdentityType.AI_PROVIDER:
            return None

        if not self._authorized(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            action_name=MODEL_PROMOTE,
        ):
            return None

        try:
            return self._registry.promote(
                promotion_id=promotion_id,
                model_id=model_id,
                version=version,
                approval_reference=approval_id or "",
                now=now,
            )
        except ModelRegistryError:
            return None

    def rollback(
        self,
        *,
        promotion_id: str,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        now: datetime,
    ) -> ModelPromotionRecord | None:
        if identity.identity_type is IdentityType.AI_PROVIDER:
            return None

        if not self._authorized(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            action_name=MODEL_ROLLBACK,
        ):
            return None

        try:
            return self._registry.rollback(
                promotion_id=promotion_id,
                approval_reference=approval_id or "",
                now=now,
            )
        except ModelRegistryError:
            return None

    def revoke(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        model_id: str,
        version: int,
        now: datetime,
    ) -> ModelRecord | None:
        if identity.identity_type is IdentityType.AI_PROVIDER:
            return None

        if not self._authorized(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            action_name=MODEL_REVOKE,
        ):
            return None

        try:
            return self._registry.revoke(
                model_id=model_id,
                version=version,
                now=now,
            )
        except ModelRegistryError:
            return None

    def _authorized(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        action_name: str,
    ) -> bool:
        if approval_id is None or not approval_id.strip():
            return False

        result = self._authorizer.authorize(
            SecurityRequest(
                request_id=request_id,
                identity=identity,
                action_name=action_name,
                approval_id=approval_id,
            )
        )

        return result.allowed
