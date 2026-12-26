"""Security-gated destructive knowledge management operations."""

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
from knowledge.policy.actions import (
    KNOWLEDGE_DELETE,
    KNOWLEDGE_INVALIDATE,
    KNOWLEDGE_REVOKE,
)
from knowledge.storage.store import (
    KnowledgePersistenceError,
    KnowledgePersistenceState,
    KnowledgeStore,
)


class AuthorizationBoundary(Protocol):
    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        ...


class KnowledgeManagementStatus(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    NOT_FOUND = "not_found"
    INVALID_STATE = "invalid_state"


@dataclass(frozen=True, slots=True)
class KnowledgeManagementResult:
    status: KnowledgeManagementStatus
    reason: str
    item: KnowledgeItem | None = None


class KnowledgeManagementService:
    """Revoke, invalidate, and delete knowledge only through security."""

    def __init__(
        self,
        *,
        store: KnowledgeStore,
        authorizer: AuthorizationBoundary,
    ) -> None:
        self._store = store
        self._authorizer = authorizer

    def revoke(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        knowledge_id: str,
        version: int,
        revocation_reference: str,
        now: datetime,
    ) -> KnowledgeManagementResult:
        denied = self._authorize(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            action_name=KNOWLEDGE_REVOKE,
        )
        if denied is not None:
            return denied

        if (
            not revocation_reference
            or revocation_reference != revocation_reference.strip()
            or now.tzinfo is None
        ):
            return self._result(
                KnowledgeManagementStatus.INVALID_STATE,
                "Knowledge revocation request is invalid.",
            )

        state = self._record_state(knowledge_id, version)
        if state is None:
            return self._not_found()
        persistence_state, status = state
        if (
            persistence_state is not KnowledgePersistenceState.ACTIVE
            or status is not KnowledgeStatus.APPROVED
        ):
            return self._invalid_state()

        try:
            revoked = self._store.revoke(
                knowledge_id,
                version,
                actor_id=identity.principal_id,
                revocation_reference=revocation_reference,
                now=now,
            )
        except KnowledgePersistenceError:
            return self._invalid_state()

        return KnowledgeManagementResult(
            status=KnowledgeManagementStatus.SUCCESS,
            reason="Knowledge revoked through explicit security gate.",
            item=revoked,
        )

    def invalidate(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        knowledge_id: str,
        version: int,
    ) -> KnowledgeManagementResult:
        denied = self._authorize(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            action_name=KNOWLEDGE_INVALIDATE,
        )
        if denied is not None:
            return denied

        state = self._record_state(knowledge_id, version)
        if state is None:
            return self._not_found()
        persistence_state, _ = state
        if persistence_state is not KnowledgePersistenceState.ACTIVE:
            return self._invalid_state()
        if not self._store.invalidate(knowledge_id, version):
            return self._invalid_state()

        return self._result(
            KnowledgeManagementStatus.SUCCESS,
            "Knowledge invalidated through explicit security gate.",
        )

    def delete(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        knowledge_id: str,
        version: int,
    ) -> KnowledgeManagementResult:
        denied = self._authorize(
            request_id=request_id,
            identity=identity,
            approval_id=approval_id,
            action_name=KNOWLEDGE_DELETE,
        )
        if denied is not None:
            return denied

        state = self._record_state(knowledge_id, version)
        if state is None:
            return self._not_found()
        persistence_state, status = state
        if (
            persistence_state is KnowledgePersistenceState.ACTIVE
            and status
            not in {
                KnowledgeStatus.REJECTED,
                KnowledgeStatus.REVOKED,
            }
        ):
            return self._invalid_state()

        try:
            deleted = self._store.delete(knowledge_id, version)
        except KnowledgePersistenceError:
            return self._invalid_state()
        if not deleted:
            return self._invalid_state()

        return self._result(
            KnowledgeManagementStatus.SUCCESS,
            "Knowledge deleted through explicit security gate.",
        )

    def _authorize(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        approval_id: str | None,
        action_name: str,
    ) -> KnowledgeManagementResult | None:
        if not isinstance(identity, RequestIdentity):
            return self._denied(
                "Knowledge management denied by security."
            )
        if identity.identity_type is IdentityType.AI_PROVIDER:
            return self._denied(
                "AI providers cannot manage stored knowledge."
            )
        if (
            not isinstance(request_id, str)
            or not request_id
            or request_id != request_id.strip()
        ):
            return self._denied("A normalized request_id is required.")
        if (
            not isinstance(approval_id, str)
            or not approval_id
            or approval_id != approval_id.strip()
        ):
            return self._denied("Explicit approval_id is required.")

        try:
            authorization = self._authorizer.authorize(
                SecurityRequest(
                    request_id=request_id,
                    identity=identity,
                    action_name=action_name,
                    approval_id=approval_id,
                )
            )
        except Exception:
            return self._denied(
                "Knowledge management denied by security."
            )

        if getattr(authorization, "allowed", None) is not True:
            return self._denied(
                "Knowledge management denied by security."
            )
        return None

    def _record_state(
        self,
        knowledge_id: str,
        version: int,
    ) -> tuple[KnowledgePersistenceState, KnowledgeStatus] | None:
        for metadata in self._store.list_metadata():
            if (
                metadata.knowledge_id == knowledge_id
                and metadata.version == version
            ):
                if (
                    metadata.persistence_state
                    is KnowledgePersistenceState.DELETED
                ):
                    return None
                return metadata.persistence_state, metadata.status
        return None

    @staticmethod
    def _result(
        status: KnowledgeManagementStatus,
        reason: str,
    ) -> KnowledgeManagementResult:
        return KnowledgeManagementResult(status=status, reason=reason)

    @classmethod
    def _denied(cls, reason: str) -> KnowledgeManagementResult:
        return cls._result(KnowledgeManagementStatus.DENIED, reason)

    @classmethod
    def _not_found(cls) -> KnowledgeManagementResult:
        return cls._result(
            KnowledgeManagementStatus.NOT_FOUND,
            "Knowledge version not found.",
        )

    @classmethod
    def _invalid_state(cls) -> KnowledgeManagementResult:
        return cls._result(
            KnowledgeManagementStatus.INVALID_STATE,
            "Knowledge version is not in a valid state for this action.",
        )
