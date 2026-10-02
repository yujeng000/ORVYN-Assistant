"""Typed, versioned knowledge-dataset contracts."""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class DatasetStatus(StrEnum):
    DRAFT = "draft"
    VALIDATED = "validated"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class DatasetEntry:
    knowledge_id: str
    knowledge_version: int
    source_id: str
    source_reference: str
    content_hash: str
    content: str
    evaluation_reference: str
    approval_reference: str

    def __post_init__(self) -> None:
        for name, value in (
            ("knowledge_id", self.knowledge_id),
            ("source_id", self.source_id),
            ("source_reference", self.source_reference),
            ("evaluation_reference", self.evaluation_reference),
            ("approval_reference", self.approval_reference),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.knowledge_version <= 0:
            raise ValueError(
                "knowledge_version must be positive."
            )

        if not _SHA256_PATTERN.fullmatch(self.content_hash):
            raise ValueError(
                "dataset entry content_hash must be SHA-256."
            )

        if not self.content.strip():
            raise ValueError(
                "dataset entry content must not be empty."
            )


@dataclass(frozen=True, slots=True)
class DatasetVersion:
    dataset_id: str
    version: int
    status: DatasetStatus
    entries: tuple[DatasetEntry, ...]
    dataset_hash: str
    builder_id: str
    created_at: datetime
    supersedes_version: int | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("dataset_id", self.dataset_id),
            ("builder_id", self.builder_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.version <= 0:
            raise ValueError(
                "dataset version must be positive."
            )

        if not self.entries:
            raise ValueError(
                "dataset must contain at least one entry."
            )

        if not _SHA256_PATTERN.fullmatch(self.dataset_hash):
            raise ValueError(
                "dataset_hash must be SHA-256."
            )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "dataset created_at must be timezone-aware."
            )

        if self.version == 1 and self.supersedes_version is not None:
            raise ValueError(
                "first dataset version cannot supersede another version."
            )

        if self.version > 1 and (
            self.supersedes_version is None
            or self.supersedes_version >= self.version
        ):
            raise ValueError(
                "later dataset version requires an older supersedes_version."
            )

        identities = tuple(
            (entry.knowledge_id, entry.knowledge_version)
            for entry in self.entries
        )

        if len(identities) != len(set(identities)):
            raise ValueError(
                "dataset knowledge identities must be unique."
            )
