"""Typed contracts for the ORVYN memory system."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


@dataclass(frozen=True, slots=True)
class MemoryCategory:
    """Extensible category identifier.

    The system provides conventional category names but does not restrict
    callers to a closed enum.
    """

    value: str

    def __post_init__(self) -> None:
        if not self.value.strip():
            raise ValueError("memory category must not be empty.")


CONVERSATION_CONTEXT = MemoryCategory("conversation/context")
PREFERENCE = MemoryCategory("preference")
PROJECT_CONTEXT = MemoryCategory("project/context")
TASK = MemoryCategory("task")
SYSTEM_STATE = MemoryCategory("system/state")


class MemoryDurability(StrEnum):
    TEMPORARY = "temporary"
    PERSISTENT = "persistent"


class MemoryStatus(StrEnum):
    ACTIVE = "active"
    INVALIDATED = "invalidated"


class MemorySensitivity(StrEnum):
    NORMAL = "normal"
    SENSITIVE = "sensitive"
    SECRET = "secret"


@dataclass(frozen=True, slots=True)
class RetentionMetadata:
    expires_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class MemoryPayload:
    """Memory carries content or a reference, never an untyped free dictionary."""

    content: str | None = None
    reference: str | None = None

    def __post_init__(self) -> None:
        has_content = self.content is not None and bool(self.content.strip())
        has_reference = self.reference is not None and bool(self.reference.strip())

        if has_content == has_reference:
            raise ValueError(
                "memory payload must contain exactly one of content or reference."
            )


@dataclass(frozen=True, slots=True)
class MemoryDraft:
    category: MemoryCategory
    payload: MemoryPayload
    source: str
    sensitivity: MemorySensitivity = MemorySensitivity.NORMAL
    confidence: float | None = None
    retention: RetentionMetadata = RetentionMetadata()

    def __post_init__(self) -> None:
        if not self.source.strip():
            raise ValueError("memory source must not be empty.")

        if self.confidence is not None and not 0.0 <= self.confidence <= 1.0:
            raise ValueError("memory confidence must be between 0 and 1.")


@dataclass(frozen=True, slots=True)
class MemoryRecord:
    memory_id: str
    created_at: datetime
    updated_at: datetime
    category: MemoryCategory
    payload: MemoryPayload
    source: str
    owner_principal_id: str
    durability: MemoryDurability
    sensitivity: MemorySensitivity
    status: MemoryStatus
    confidence: float | None
    retention: RetentionMetadata

    def __post_init__(self) -> None:
        if not self.memory_id.strip():
            raise ValueError("memory_id must not be empty.")
        if not self.owner_principal_id.strip():
            raise ValueError("owner_principal_id must not be empty.")
        if self.durability is not MemoryDurability.PERSISTENT:
            raise ValueError("MemoryStore records must be persistent.")


@dataclass(frozen=True, slots=True)
class MemoryFilter:
    category: MemoryCategory | None = None
    source: str | None = None
    status: MemoryStatus | None = MemoryStatus.ACTIVE
    sensitivity: MemorySensitivity | None = None


@dataclass(frozen=True, slots=True)
class TemporaryContext:
    """Request-local context. It is never inserted into MemoryStore."""

    content: str
    source: str

    def __post_init__(self) -> None:
        if not self.content.strip():
            raise ValueError("temporary context content must not be empty.")
        if not self.source.strip():
            raise ValueError("temporary context source must not be empty.")
