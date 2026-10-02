"""Typed collector contracts for untrusted raw knowledge."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from knowledge.contracts.knowledge import (
    KnowledgeItem,
    KnowledgeSourceType,
)


class CollectionStatus(StrEnum):
    SUCCESS = "success"
    REJECTED = "rejected"
    RESOURCE_LIMIT = "resource_limit"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class CollectionRequest:
    request_id: str
    source_id: str
    source_type: KnowledgeSourceType
    source_reference: str
    requested_items: int = 1

    def __post_init__(self) -> None:
        for name, value in (
            ("request_id", self.request_id),
            ("source_id", self.source_id),
            ("source_reference", self.source_reference),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.requested_items <= 0:
            raise ValueError(
                "requested_items must be positive."
            )


@dataclass(frozen=True, slots=True)
class CollectionResult:
    status: CollectionStatus
    items: tuple[KnowledgeItem, ...]
    error: str | None = None

    def __post_init__(self) -> None:
        if (
            self.status is CollectionStatus.SUCCESS
            and not self.items
        ):
            raise ValueError(
                "successful collection requires at least one item."
            )

        if (
            self.status is not CollectionStatus.SUCCESS
            and self.items
        ):
            raise ValueError(
                "failed collection must not release candidate items."
            )


class Collector(Protocol):
    """Collector boundary.

    A collector only returns COLLECTED candidates. It has no approval,
    tool, policy, permission, privilege, model, or production authority.
    """

    @property
    def collector_id(self) -> str:
        ...

    def collect(
        self,
        request: CollectionRequest,
        *,
        now: datetime,
    ) -> CollectionResult:
        ...
