"""Typed contracts for PHASE 14 Master AI coordination."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from interfaces.orchestration import AIRole
from interfaces.security import RequestIdentity


class MasterAIMode(StrEnum):
    SINGLE_AI = "single_ai"
    MULTI_AI = "multi_ai"


class MasterAIStatus(StrEnum):
    RECEIVED = "received"
    PLANNING = "planning"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    REJECTED = "rejected"


class PlanStepKind(StrEnum):
    AI_TASK = "ai_task"
    KNOWLEDGE = "knowledge"
    TOOL = "tool"
    PC_AGENT = "pc_agent"
    PRIVILEGE = "privilege"


class TaskPlanStatus(StrEnum):
    CREATED = "created"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class MasterAIRequest:
    request_id: str
    conversation_id: str
    controller_id: str
    identity: RequestIdentity
    text: str
    created_at: datetime
    expires_at: datetime
    mode: MasterAIMode = MasterAIMode.SINGLE_AI
    session_id: str | None = None
    source_channel: str | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("request_id", self.request_id),
            ("conversation_id", self.conversation_id),
            ("controller_id", self.controller_id),
            ("text", self.text),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.identity.principal_id != self.controller_id:
            raise ValueError(
                "Master AI controller identity must match caller identity."
            )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "Master AI created_at must be timezone-aware."
            )

        if self.expires_at.tzinfo is None:
            raise ValueError(
                "Master AI expires_at must be timezone-aware."
            )

        if self.expires_at <= self.created_at:
            raise ValueError(
                "Master AI request expiration must follow creation."
            )

        if self.session_id is not None and (
            not self.session_id
            or self.session_id != self.session_id.strip()
        ):
            raise ValueError(
                "Master AI session_id must be normalized."
            )

        if self.source_channel is not None and (
            not self.source_channel
            or self.source_channel
            != self.source_channel.strip()
        ):
            raise ValueError(
                "Master AI source_channel must be normalized."
            )


@dataclass(frozen=True, slots=True)
class MasterAIParameter:
    name: str
    value: str | int | float | bool | None

    def __post_init__(self) -> None:
        if not self.name or self.name != self.name.strip():
            raise ValueError(
                "Master AI parameter name must be normalized."
            )


@dataclass(frozen=True, slots=True)
class PlannedTask:
    task_id: str
    role: AIRole
    objective: str
    kind: PlanStepKind
    requested_capabilities: frozenset[str] = frozenset()
    parent_task_id: str | None = None
    tool_id: str | None = None
    target_agent_id: str | None = None
    target: str | None = None
    parameters: tuple[MasterAIParameter, ...] = ()
    routing_constraints: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name, value in (
            ("task_id", self.task_id),
            ("objective", self.objective),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        for optional_name, optional_value in (
            ("parent_task_id", self.parent_task_id),
            ("tool_id", self.tool_id),
            ("target_agent_id", self.target_agent_id),
            ("target", self.target),
        ):
            if optional_value is not None and (
                not optional_value
                or optional_value != optional_value.strip()
            ):
                raise ValueError(
                    f"{optional_name} must be normalized."
                )

        if self.parent_task_id == self.task_id:
            raise ValueError(
                "planned task cannot be its own parent."
            )

        parameter_names = tuple(
            item.name
            for item in self.parameters
        )

        if len(parameter_names) != len(set(parameter_names)):
            raise ValueError(
                "planned task parameter names must be unique."
            )

        for capability in self.requested_capabilities:
            if (
                not capability
                or capability != capability.strip()
            ):
                raise ValueError(
                    "planned capability must be normalized."
                )

        for constraint in self.routing_constraints:
            if (
                not constraint
                or constraint != constraint.strip()
            ):
                raise ValueError(
                    "planned routing constraint must be normalized."
                )

        if (
            self.kind is not PlanStepKind.AI_TASK
            and self.routing_constraints
        ):
            raise ValueError(
                "routing constraints are valid only for AI_TASK steps."
            )

        if (
            self.kind is PlanStepKind.KNOWLEDGE
            and self.tool_id is None
        ):
            raise ValueError(
                "knowledge plan step requires an action identifier."
            )

        if self.kind is PlanStepKind.TOOL and self.tool_id is None:
            raise ValueError(
                "tool plan step requires tool_id."
            )

        if (
            self.kind is PlanStepKind.PC_AGENT
            and (
                self.tool_id is None
                or self.target_agent_id is None
            )
        ):
            raise ValueError(
                "PC Agent step requires tool_id and target_agent_id."
            )

        if self.kind is PlanStepKind.PRIVILEGE and self.tool_id is None:
            raise ValueError(
                "privilege plan step requires tool_id."
            )


@dataclass(frozen=True, slots=True)
class TaskPlan:
    plan_id: str
    request_id: str
    mode: MasterAIMode
    tasks: tuple[PlannedTask, ...]
    created_at: datetime
    expires_at: datetime
    status: TaskPlanStatus = TaskPlanStatus.CREATED

    def __post_init__(self) -> None:
        for name, value in (
            ("plan_id", self.plan_id),
            ("request_id", self.request_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if not self.tasks:
            raise ValueError(
                "Master AI task plan must contain at least one task."
            )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "task plan created_at must be timezone-aware."
            )

        if self.expires_at.tzinfo is None:
            raise ValueError(
                "task plan expires_at must be timezone-aware."
            )

        if self.expires_at <= self.created_at:
            raise ValueError(
                "task plan expiration must follow creation."
            )

        ids = tuple(task.task_id for task in self.tasks)

        if len(ids) != len(set(ids)):
            raise ValueError(
                "task plan task IDs must be unique."
            )

        seen: set[str] = set()

        for task in self.tasks:
            if (
                task.parent_task_id is not None
                and task.parent_task_id not in seen
            ):
                raise ValueError(
                    "planned parent must appear before its child."
                )

            seen.add(task.task_id)


@dataclass(frozen=True, slots=True)
class MasterAIResult:
    request_id: str
    plan_id: str | None
    status: MasterAIStatus
    text: str | None
    created_at: datetime
    completed_at: datetime | None
    delegated_task_ids: tuple[str, ...] = ()
    error: str | None = None

    def __post_init__(self) -> None:
        if not self.request_id.strip():
            raise ValueError(
                "Master AI result request_id must not be empty."
            )

        if self.plan_id is not None and not self.plan_id.strip():
            raise ValueError(
                "Master AI result plan_id must not be empty."
            )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "Master AI result created_at must be timezone-aware."
            )

        if (
            self.completed_at is not None
            and self.completed_at.tzinfo is None
        ):
            raise ValueError(
                "Master AI completed_at must be timezone-aware."
            )

        if (
            self.completed_at is not None
            and self.completed_at < self.created_at
        ):
            raise ValueError(
                "Master AI completion cannot precede creation."
            )

        if (
            self.status is MasterAIStatus.COMPLETED
            and (
                self.text is None
                or not self.text.strip()
            )
        ):
            raise ValueError(
                "completed Master AI result requires text."
            )
