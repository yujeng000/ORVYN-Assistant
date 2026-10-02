"""Security-gated dataset builder over approved knowledge."""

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
from knowledge.datasets.contracts import (
    DatasetEntry,
    DatasetStatus,
    DatasetVersion,
)
from knowledge.datasets.integrity import dataset_content_hash
from knowledge.datasets.store import DatasetStore
from knowledge.policy.actions import KNOWLEDGE_DATASET_BUILD
from knowledge.provenance.validation import ProvenanceValidator
from knowledge.storage.integrity import content_sha256
from memory.contracts import MemoryPayload
from memory.safety import BasicMemorySecretDetector, MemorySecretDetector


class AuthorizationBoundary(Protocol):
    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        ...


class ApprovedKnowledgeSource(Protocol):
    def retrieve_approved(self) -> tuple[KnowledgeItem, ...]:
        ...


class DatasetBuildStatus(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    INVALID_SOURCE = "invalid_source"
    RESOURCE_LIMIT = "resource_limit"
    UNCHANGED = "unchanged"


@dataclass(frozen=True, slots=True)
class DatasetBuildResult:
    status: DatasetBuildStatus
    dataset: DatasetVersion | None
    reason: str


class KnowledgeDatasetBuilder:
    """Build datasets; never invokes training or model promotion."""

    def __init__(
        self,
        *,
        source: ApprovedKnowledgeSource,
        store: DatasetStore,
        authorizer: AuthorizationBoundary,
        builder_id: str = "knowledge.dataset.builder",
        max_items: int = 1024,
        max_chars: int = 1_000_000,
        provenance_validator: ProvenanceValidator | None = None,
        secret_detector: MemorySecretDetector | None = None,
    ) -> None:
        if not builder_id or builder_id != builder_id.strip():
            raise ValueError(
                "builder_id must be normalized."
            )

        if max_items <= 0:
            raise ValueError(
                "max_items must be positive."
            )

        if max_chars <= 0:
            raise ValueError(
                "max_chars must be positive."
            )

        self._source = source
        self._store = store
        self._authorizer = authorizer
        self._builder_id = builder_id
        self._max_items = max_items
        self._max_chars = max_chars
        self._provenance_validator = (
            provenance_validator
            or ProvenanceValidator()
        )
        self._secret_detector = (
            secret_detector
            or BasicMemorySecretDetector()
        )

    def build(
        self,
        *,
        dataset_id: str,
        request_id: str,
        identity: RequestIdentity,
        now: datetime,
    ) -> DatasetBuildResult:
        for name, value in (
            ("dataset_id", dataset_id),
            ("request_id", request_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be normalized."
                )

        if now.tzinfo is None:
            raise ValueError(
                "dataset build clock must be timezone-aware."
            )

        authorization = self._authorizer.authorize(
            SecurityRequest(
                request_id=request_id,
                identity=identity,
                action_name=KNOWLEDGE_DATASET_BUILD,
            )
        )

        if not authorization.allowed:
            return DatasetBuildResult(
                status=DatasetBuildStatus.DENIED,
                dataset=None,
                reason="Dataset build denied by security.",
            )

        approved = self._source.retrieve_approved()

        if not approved:
            return DatasetBuildResult(
                status=DatasetBuildStatus.INVALID_SOURCE,
                dataset=None,
                reason="No approved knowledge is available.",
            )

        if len(approved) > self._max_items:
            return DatasetBuildResult(
                status=DatasetBuildStatus.RESOURCE_LIMIT,
                dataset=None,
                reason="Dataset item limit exceeded.",
            )

        entries: list[DatasetEntry] = []
        total_chars = 0

        for item in sorted(
            approved,
            key=lambda candidate: (
                candidate.knowledge_id,
                candidate.version,
            ),
        ):
            if item.status is not KnowledgeStatus.APPROVED:
                return self._invalid_source(
                    "Dataset source contains non-approved knowledge."
                )

            if (
                item.evaluation_reference is None
                or item.approval_reference is None
            ):
                return self._invalid_source(
                    "Approved knowledge is missing evaluation/approval provenance."
                )

            if content_sha256(item.content) != item.content_hash:
                return self._invalid_source(
                    "Knowledge content integrity validation failed."
                )

            provenance = self._provenance_validator.validate(
                item.provenance,
                expected_source_id=item.source_id,
                expected_content_hash=item.content_hash,
            )

            if not provenance.valid:
                return self._invalid_source(
                    "Knowledge provenance validation failed."
                )

            if self._secret_detector.contains_secret(
                MemoryPayload(content=item.content)
            ):
                return self._invalid_source(
                    "Secret-bearing knowledge cannot enter a dataset."
                )

            total_chars += len(item.content)

            if total_chars > self._max_chars:
                return DatasetBuildResult(
                    status=DatasetBuildStatus.RESOURCE_LIMIT,
                    dataset=None,
                    reason="Dataset character limit exceeded.",
                )

            entries.append(
                DatasetEntry(
                    knowledge_id=item.knowledge_id,
                    knowledge_version=item.version,
                    source_id=item.source_id,
                    source_reference=item.source_reference,
                    content_hash=item.content_hash,
                    content=item.content,
                    evaluation_reference=item.evaluation_reference,
                    approval_reference=item.approval_reference,
                )
            )

        entry_tuple = tuple(entries)
        digest = dataset_content_hash(
            entry_tuple
        )

        latest = self._store.latest(
            dataset_id
        )

        if (
            latest is not None
            and latest.dataset_hash == digest
        ):
            return DatasetBuildResult(
                status=DatasetBuildStatus.UNCHANGED,
                dataset=latest,
                reason="Approved knowledge set is unchanged.",
            )

        version = (
            1
            if latest is None
            else latest.version + 1
        )

        dataset = DatasetVersion(
            dataset_id=dataset_id,
            version=version,
            status=DatasetStatus.DRAFT,
            entries=entry_tuple,
            dataset_hash=digest,
            builder_id=self._builder_id,
            created_at=now,
            supersedes_version=(
                None
                if latest is None
                else latest.version
            ),
        )

        self._store.insert(
            dataset
        )

        return DatasetBuildResult(
            status=DatasetBuildStatus.SUCCESS,
            dataset=dataset,
            reason="Versioned dataset candidate created.",
        )

    @staticmethod
    def _invalid_source(
        reason: str,
    ) -> DatasetBuildResult:
        return DatasetBuildResult(
            status=DatasetBuildStatus.INVALID_SOURCE,
            dataset=None,
            reason=reason,
        )
