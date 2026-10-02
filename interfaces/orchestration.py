"""Typed contracts for PHASE 13 multi-AI orchestration."""

from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum, StrEnum

from interfaces.provider import AIMessage
from interfaces.security import PermissionLevel


class AIRole(StrEnum):
    """Routing metadata only; roles never grant permission."""

    GENERAL = "general"
    CODING = "coding"
    LOGIC = "logic"
    RESEARCH = "research"
    REVIEWER = "reviewer"


class ProviderStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"
    UNAVAILABLE = "unavailable"
    REVOKED = "revoked"


class TaskPriority(IntEnum):
    LOW = 10
    NORMAL = 20
    HIGH = 30


class OrchestrationStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class ProviderIdentity:
    """Non-secret provider metadata used only for routing."""

    provider_id: str
    provider_type: str
    display_name: str
    roles: frozenset[AIRole]
    capabilities: frozenset[str]
    status: ProviderStatus = ProviderStatus.ACTIVE
    version: str | None = None
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        for name, value in (
            ("provider_id", self.provider_id),
            ("provider_type", self.provider_type),
            ("display_name", self.display_name),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.version is not None and (
            not self.version
            or self.version != self.version.strip()
        ):
            raise ValueError(
                "version must be a non-empty normalized string."
            )

        if not self.roles:
            raise ValueError(
                "provider must declare at least one AI role."
            )

        for capability in self.capabilities:
            if (
                not capability
                or capability != capability.strip()
            ):
                raise ValueError(
                    "provider capability must be normalized."
                )

        metadata_keys = tuple(
            key
            for key, _ in self.metadata
        )

        if len(metadata_keys) != len(set(metadata_keys)):
            raise ValueError(
                "provider metadata keys must be unique."
            )

        forbidden_fragments = (
            "api_key",
            "apikey",
            "password",
            "private_key",
            "secret",
            "token",
            "credential",
        )

        for key, value in self.metadata:
            normalized_key = key.strip().lower()

            if not normalized_key or key != key.strip():
                raise ValueError(
                    "provider metadata key must be normalized."
                )

            if any(
                fragment in normalized_key
                for fragment in forbidden_fragments
            ):
                raise ValueError(
                    "secret-bearing provider metadata is forbidden."
                )

            if value != value.strip():
                raise ValueError(
                    "provider metadata value must be normalized."
                )


@dataclass(frozen=True, slots=True)
class OrchestrationTask:
    task_id: str
    request_id: str
    role: AIRole
    objective: str
    input: tuple[AIMessage, ...]
    constraints: tuple[str, ...]
    priority: TaskPriority
    created_at: datetime
    expires_at: datetime
    requested_capabilities: frozenset[str]
    parent_task_id: str | None = None
    depth: int = 0

    def __post_init__(self) -> None:
        for name, value in (
            ("task_id", self.task_id),
            ("request_id", self.request_id),
            ("objective", self.objective),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.parent_task_id is not None and (
            not self.parent_task_id
            or self.parent_task_id
            != self.parent_task_id.strip()
        ):
            raise ValueError(
                "parent_task_id must be normalized."
            )

        if not self.input:
            raise ValueError(
                "orchestration task input must not be empty."
            )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "task created_at must be timezone-aware."
            )

        if self.expires_at.tzinfo is None:
            raise ValueError(
                "task expires_at must be timezone-aware."
            )

        if self.expires_at <= self.created_at:
            raise ValueError(
                "task expires_at must be after created_at."
            )

        if self.depth < 0:
            raise ValueError(
                "task depth must not be negative."
            )

        for constraint in self.constraints:
            if (
                not constraint
                or constraint != constraint.strip()
            ):
                raise ValueError(
                    "task constraints must be normalized."
                )

        for capability in self.requested_capabilities:
            if (
                not capability
                or capability != capability.strip()
            ):
                raise ValueError(
                    "requested capabilities must be normalized."
                )


@dataclass(frozen=True, slots=True)
class OrchestrationResult:
    task_id: str
    provider_id: str
    role: AIRole
    status: OrchestrationStatus
    output: str | None
    error: str | None
    created_at: datetime
    completed_at: datetime | None
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        for name, value in (
            ("task_id", self.task_id),
            ("provider_id", self.provider_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "result created_at must be timezone-aware."
            )

        if (
            self.completed_at is not None
            and self.completed_at.tzinfo is None
        ):
            raise ValueError(
                "result completed_at must be timezone-aware."
            )

        if (
            self.completed_at is not None
            and self.completed_at < self.created_at
        ):
            raise ValueError(
                "result completed_at cannot precede created_at."
            )

        if (
            self.status is OrchestrationStatus.COMPLETED
            and self.output is None
        ):
            raise ValueError(
                "completed result requires output."
            )

        metadata_keys = tuple(
            key
            for key, _ in self.metadata
        )

        if len(metadata_keys) != len(set(metadata_keys)):
            raise ValueError(
                "result metadata keys must be unique."
            )


@dataclass(frozen=True, slots=True)
class DelegationRequest:
    parent_task_id: str
    child_task_id: str
    request_id: str
    role: AIRole
    scope: frozenset[str]
    created_at: datetime
    expires_at: datetime
    parent_permission: PermissionLevel
    requested_permission: PermissionLevel
    child_depth: int

    def __post_init__(self) -> None:
        for name, value in (
            ("parent_task_id", self.parent_task_id),
            ("child_task_id", self.child_task_id),
            ("request_id", self.request_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.parent_task_id == self.child_task_id:
            raise ValueError(
                "child task cannot reference itself as parent."
            )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "delegation created_at must be timezone-aware."
            )

        if self.expires_at.tzinfo is None:
            raise ValueError(
                "delegation expires_at must be timezone-aware."
            )

        if self.expires_at <= self.created_at:
            raise ValueError(
                "delegation expires_at must be after created_at."
            )

        if self.child_depth <= 0:
            raise ValueError(
                "delegated child depth must be positive."
            )

        if self.requested_permission > self.parent_permission:
            raise ValueError(
                "child permission cannot exceed parent permission."
            )

        for item in self.scope:
            if not item or item != item.strip():
                raise ValueError(
                    "delegation scope must be normalized."
                )


@dataclass(frozen=True, slots=True)
class OrchestrationLimits:
    """Conservative PHASE 13 resource ceilings."""

    max_concurrent_tasks: int = 2
    max_task_depth: int = 2
    max_child_tasks: int = 4
    task_timeout_seconds: float = 60.0

    def __post_init__(self) -> None:
        if self.max_concurrent_tasks <= 0:
            raise ValueError(
                "max_concurrent_tasks must be positive."
            )

        if self.max_task_depth < 0:
            raise ValueError(
                "max_task_depth must not be negative."
            )

        if self.max_child_tasks < 0:
            raise ValueError(
                "max_child_tasks must not be negative."
            )

        if self.task_timeout_seconds <= 0:
            raise ValueError(
                "task_timeout_seconds must be positive."
            )
