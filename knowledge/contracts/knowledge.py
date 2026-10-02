"""Typed contracts for the PHASE 15 knowledge lifecycle."""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _require_normalized(
    value: str,
    *,
    name: str,
) -> None:
    if not value or value != value.strip():
        raise ValueError(
            f"{name} must be a non-empty normalized string."
        )


def _require_aware(
    value: datetime,
    *,
    name: str,
) -> None:
    if value.tzinfo is None:
        raise ValueError(
            f"{name} must be timezone-aware."
        )


class KnowledgeSourceType(StrEnum):
    INTERNET = "internet"
    API = "api"
    DOCUMENT = "document"
    USER = "user"
    INTERNAL = "internal"
    TEST = "test"


class KnowledgeStatus(StrEnum):
    COLLECTED = "collected"
    FILTERED = "filtered"
    QUARANTINED = "quarantined"
    NORMALIZED = "normalized"
    CANDIDATE = "candidate"
    EVALUATED = "evaluated"
    APPROVED = "approved"
    REJECTED = "rejected"
    REVOKED = "revoked"


class SourceTrustLevel(StrEnum):
    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ProcessingStage(StrEnum):
    COLLECTED = "collected"
    FILTERED = "filtered"
    QUARANTINED = "quarantined"
    NORMALIZED = "normalized"
    CANDIDATE = "candidate"
    EVALUATED = "evaluated"
    APPROVED = "approved"
    REJECTED = "rejected"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class SourceTrustMetadata:
    level: SourceTrustLevel = SourceTrustLevel.UNKNOWN
    reputation_score: float | None = None
    assessor_id: str | None = None
    assessed_at: datetime | None = None
    reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.reputation_score is not None and not (
            0.0 <= self.reputation_score <= 1.0
        ):
            raise ValueError(
                "reputation_score must be between 0 and 1."
            )

        if self.assessor_id is not None:
            _require_normalized(
                self.assessor_id,
                name="assessor_id",
            )

        if self.assessed_at is not None:
            _require_aware(
                self.assessed_at,
                name="assessed_at",
            )

        if (
            self.reputation_score is not None
            and (
                self.assessor_id is None
                or self.assessed_at is None
            )
        ):
            raise ValueError(
                "scored reputation requires assessor and timestamp."
            )

        for reason in self.reasons:
            _require_normalized(
                reason,
                name="trust reason",
            )


@dataclass(frozen=True, slots=True)
class ProcessingStageRecord:
    stage: ProcessingStage
    timestamp: datetime
    actor_id: str
    outcome: str
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        _require_aware(
            self.timestamp,
            name="processing stage timestamp",
        )
        _require_normalized(
            self.actor_id,
            name="processing stage actor_id",
        )
        _require_normalized(
            self.outcome,
            name="processing stage outcome",
        )

        keys = tuple(
            key
            for key, _ in self.metadata
        )

        if len(keys) != len(set(keys)):
            raise ValueError(
                "processing stage metadata keys must be unique."
            )

        forbidden_fragments = (
            "api_key",
            "apikey",
            "password",
            "private_key",
            "secret",
            "token",
            "credential",
            "cookie",
        )

        for key, value in self.metadata:
            _require_normalized(
                key,
                name="processing stage metadata key",
            )

            if any(
                fragment in key.casefold()
                for fragment in forbidden_fragments
            ):
                raise ValueError(
                    "secret-bearing provenance metadata is forbidden."
                )

            if value != value.strip():
                raise ValueError(
                    "processing stage metadata value must be normalized."
                )


@dataclass(frozen=True, slots=True)
class KnowledgeProvenance:
    source_id: str
    source_type: KnowledgeSourceType
    source_reference: str
    collected_at: datetime
    content_hash: str
    trust: SourceTrustMetadata
    stages: tuple[ProcessingStageRecord, ...]

    def __post_init__(self) -> None:
        _require_normalized(
            self.source_id,
            name="source_id",
        )
        _require_normalized(
            self.source_reference,
            name="source_reference",
        )
        _require_aware(
            self.collected_at,
            name="collected_at",
        )

        if not _SHA256_PATTERN.fullmatch(
            self.content_hash
        ):
            raise ValueError(
                "content_hash must be a lowercase SHA-256 digest."
            )

        previous_timestamp: datetime | None = None

        for stage in self.stages:
            if stage.timestamp < self.collected_at:
                raise ValueError(
                    "processing stage cannot predate collection."
                )

            if (
                previous_timestamp is not None
                and stage.timestamp < previous_timestamp
            ):
                raise ValueError(
                    "processing stages must be chronological."
                )

            previous_timestamp = stage.timestamp


@dataclass(frozen=True, slots=True)
class KnowledgeItem:
    knowledge_id: str
    source_id: str
    source_type: KnowledgeSourceType
    source_reference: str
    collected_at: datetime
    content_hash: str
    provenance: KnowledgeProvenance
    trust: SourceTrustMetadata
    status: KnowledgeStatus
    version: int
    content: str
    created_at: datetime
    updated_at: datetime
    supersedes_version: int | None = None
    evaluation_reference: str | None = None
    approval_reference: str | None = None
    revocation_reference: str | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("knowledge_id", self.knowledge_id),
            ("source_id", self.source_id),
            ("source_reference", self.source_reference),
        ):
            _require_normalized(
                value,
                name=name,
            )

        if not self.content.strip():
            raise ValueError(
                "content must contain non-whitespace data."
            )

        _require_aware(
            self.collected_at,
            name="collected_at",
        )
        _require_aware(
            self.created_at,
            name="created_at",
        )
        _require_aware(
            self.updated_at,
            name="updated_at",
        )

        if self.updated_at < self.created_at:
            raise ValueError(
                "updated_at cannot predate created_at."
            )

        if self.version <= 0:
            raise ValueError(
                "knowledge version must be positive."
            )

        if (
            self.supersedes_version is not None
            and (
                self.supersedes_version <= 0
                or self.supersedes_version >= self.version
            )
        ):
            raise ValueError(
                "supersedes_version must reference an older version."
            )

        if not _SHA256_PATTERN.fullmatch(
            self.content_hash
        ):
            raise ValueError(
                "content_hash must be a lowercase SHA-256 digest."
            )

        if self.provenance.source_id != self.source_id:
            raise ValueError(
                "knowledge/provenance source_id mismatch."
            )

        if self.provenance.source_type is not self.source_type:
            raise ValueError(
                "knowledge/provenance source_type mismatch."
            )

        if (
            self.provenance.source_reference
            != self.source_reference
        ):
            raise ValueError(
                "knowledge/provenance source reference mismatch."
            )

        if (
            self.provenance.collected_at
            != self.collected_at
        ):
            raise ValueError(
                "knowledge/provenance collection time mismatch."
            )

        if self.provenance.content_hash != self.content_hash:
            raise ValueError(
                "knowledge/provenance content hash mismatch."
            )

        for optional_name, optional_value in (
            (
                "evaluation_reference",
                self.evaluation_reference,
            ),
            (
                "approval_reference",
                self.approval_reference,
            ),
            (
                "revocation_reference",
                self.revocation_reference,
            ),
        ):
            if optional_value is not None:
                _require_normalized(
                    optional_value,
                    name=optional_name,
                )

        if (
            self.status is KnowledgeStatus.APPROVED
            and (
                self.evaluation_reference is None
                or self.approval_reference is None
            )
        ):
            raise ValueError(
                "approved knowledge requires evaluation and approval references."
            )

        if (
            self.status is KnowledgeStatus.REVOKED
            and (
                self.approval_reference is None
                or self.revocation_reference is None
            )
        ):
            raise ValueError(
                "revoked knowledge requires approval and revocation references."
            )
