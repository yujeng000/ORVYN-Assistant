"""Authorized, bounded retrieval of approved knowledge only."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from interfaces.security import (
    AuthorizationResult,
    RequestIdentity,
    SecurityRequest,
)
from knowledge.contracts.knowledge import KnowledgeItem, KnowledgeStatus
from knowledge.policy.actions import KNOWLEDGE_RETRIEVE
from knowledge.provenance.validation import ProvenanceValidator
from knowledge.storage.integrity import content_sha256


class AuthorizationBoundary(Protocol):
    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        ...


class ApprovedKnowledgeSource(Protocol):
    def retrieve_approved(self) -> tuple[KnowledgeItem, ...]:
        ...


class KnowledgeRetrievalStatus(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    INTEGRITY_REJECTED = "integrity_rejected"


@dataclass(frozen=True, slots=True)
class KnowledgeRetrievalResult:
    status: KnowledgeRetrievalStatus
    records: tuple[KnowledgeItem, ...]
    truncated: bool
    reason: str


class KnowledgeRetrievalService:
    """Knowledge remains data and never receives execution authority."""

    def __init__(
        self,
        *,
        store: ApprovedKnowledgeSource,
        authorizer: AuthorizationBoundary,
        max_results: int = 8,
        max_chars: int = 8192,
        provenance_validator: ProvenanceValidator | None = None,
    ) -> None:
        if max_results <= 0:
            raise ValueError("max_results must be positive.")

        if max_chars <= 0:
            raise ValueError("max_chars must be positive.")

        self._store = store
        self._authorizer = authorizer
        self._max_results = max_results
        self._max_chars = max_chars
        self._provenance_validator = (
            provenance_validator
            or ProvenanceValidator()
        )

    def retrieve(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        query: str,
    ) -> KnowledgeRetrievalResult:
        if not request_id or request_id != request_id.strip():
            raise ValueError("request_id must be normalized.")

        if not query.strip():
            raise ValueError("knowledge query must not be empty.")

        authorization = self._authorizer.authorize(
            SecurityRequest(
                request_id=request_id,
                identity=identity,
                action_name=KNOWLEDGE_RETRIEVE,
            )
        )

        if not authorization.allowed:
            return KnowledgeRetrievalResult(
                status=KnowledgeRetrievalStatus.DENIED,
                records=(),
                truncated=False,
                reason="Knowledge retrieval denied by security.",
            )

        approved = self._store.retrieve_approved()

        for item in approved:
            if item.status is not KnowledgeStatus.APPROVED:
                return self._integrity_failure()

            if content_sha256(item.content) != item.content_hash:
                return self._integrity_failure()

            provenance = self._provenance_validator.validate(
                item.provenance,
                expected_source_id=item.source_id,
                expected_content_hash=item.content_hash,
            )

            if not provenance.valid:
                return self._integrity_failure()

        query_tokens = {
            token
            for token in query.casefold().split()
            if token
        }

        ranked = sorted(
            approved,
            key=lambda item: (
                -self._score(
                    item.content,
                    query_tokens,
                ),
                item.knowledge_id,
                -item.version,
            ),
        )

        selected: list[KnowledgeItem] = []
        used_chars = 0
        truncated = False

        for item in ranked:
            if len(selected) >= self._max_results:
                truncated = True
                break

            item_chars = len(item.content)

            if used_chars + item_chars > self._max_chars:
                truncated = True
                break

            selected.append(item)
            used_chars += item_chars

        return KnowledgeRetrievalResult(
            status=KnowledgeRetrievalStatus.SUCCESS,
            records=tuple(selected),
            truncated=truncated,
            reason="Approved knowledge retrieval completed.",
        )

    @staticmethod
    def _score(
        content: str,
        query_tokens: set[str],
    ) -> int:
        candidate = content.casefold()

        return sum(
            1
            for token in query_tokens
            if token in candidate
        )

    @staticmethod
    def _integrity_failure() -> KnowledgeRetrievalResult:
        return KnowledgeRetrievalResult(
            status=KnowledgeRetrievalStatus.INTEGRITY_REJECTED,
            records=(),
            truncated=False,
            reason="Trusted knowledge integrity validation failed.",
        )
