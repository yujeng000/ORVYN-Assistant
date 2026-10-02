"""Bounded PHASE 13 task-tree and resource control."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from interfaces.orchestration import (
    DelegationRequest,
    OrchestrationLimits,
    OrchestrationTask,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class TaskControlCode(StrEnum):
    DUPLICATE_TASK = "duplicate_task"
    EXPIRED = "expired"
    TIMEOUT_LIMIT = "timeout_limit"
    MAX_CONCURRENT = "max_concurrent"
    MAX_DEPTH = "max_depth"
    MAX_CHILDREN = "max_children"
    PARENT_NOT_FOUND = "parent_not_found"
    PARENT_NOT_ACTIVE = "parent_not_active"
    INVALID_RELATION = "invalid_relation"
    CANCELLED = "cancelled"


class TaskControlError(RuntimeError):
    def __init__(
        self,
        code: TaskControlCode,
        message: str,
    ) -> None:
        super().__init__(message)
        self.code = code


class TaskRuntimeState(StrEnum):
    ACTIVE = "active"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class TaskTreeRecord:
    task: OrchestrationTask
    state: TaskRuntimeState


class TaskTreeController:
    """Conservative bounded task-tree admission controller."""

    def __init__(
        self,
        limits: OrchestrationLimits,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._limits = limits
        self._clock = clock
        self._records: dict[str, TaskTreeRecord] = {}
        self._children: dict[str, list[str]] = {}

    def register(
        self,
        task: OrchestrationTask,
    ) -> None:
        if task.task_id in self._records:
            raise TaskControlError(
                TaskControlCode.DUPLICATE_TASK,
                "Task ID is already registered.",
            )

        now = self._clock()

        if now >= task.expires_at:
            raise TaskControlError(
                TaskControlCode.EXPIRED,
                "Expired task cannot be admitted.",
            )

        duration = (
            task.expires_at - task.created_at
        ).total_seconds()

        if duration > self._limits.task_timeout_seconds:
            raise TaskControlError(
                TaskControlCode.TIMEOUT_LIMIT,
                "Task lifetime exceeds configured timeout limit.",
            )

        if task.depth > self._limits.max_task_depth:
            raise TaskControlError(
                TaskControlCode.MAX_DEPTH,
                "Task depth exceeds configured maximum.",
            )

        if self.active_count() >= self._limits.max_concurrent_tasks:
            raise TaskControlError(
                TaskControlCode.MAX_CONCURRENT,
                "Maximum concurrent task count reached.",
            )

        if task.parent_task_id is None:
            if task.depth != 0:
                raise TaskControlError(
                    TaskControlCode.INVALID_RELATION,
                    "Root task depth must be zero.",
                )
        else:
            self._validate_child_relation(task)

        self._records[task.task_id] = TaskTreeRecord(
            task=task,
            state=TaskRuntimeState.ACTIVE,
        )

        if task.parent_task_id is not None:
            self._children.setdefault(
                task.parent_task_id,
                [],
            ).append(task.task_id)

    def validate_delegation(
        self,
        *,
        parent: OrchestrationTask,
        delegation: DelegationRequest,
    ) -> None:
        if delegation.parent_task_id != parent.task_id:
            raise TaskControlError(
                TaskControlCode.INVALID_RELATION,
                "Delegation parent does not match parent task.",
            )

        if delegation.request_id != parent.request_id:
            raise TaskControlError(
                TaskControlCode.INVALID_RELATION,
                "Delegation request ID must match parent task.",
            )

        if delegation.child_depth != parent.depth + 1:
            raise TaskControlError(
                TaskControlCode.INVALID_RELATION,
                "Delegation child depth must be parent depth plus one.",
            )

        if delegation.child_depth > self._limits.max_task_depth:
            raise TaskControlError(
                TaskControlCode.MAX_DEPTH,
                "Delegation exceeds maximum task depth.",
            )

        if delegation.created_at < parent.created_at:
            raise TaskControlError(
                TaskControlCode.INVALID_RELATION,
                "Delegation cannot predate parent task.",
            )

        if delegation.expires_at > parent.expires_at:
            raise TaskControlError(
                TaskControlCode.INVALID_RELATION,
                "Delegated task cannot outlive parent task.",
            )

    def cancel(
        self,
        task_id: str,
    ) -> tuple[str, ...]:
        record = self._require(task_id)

        if record.state is TaskRuntimeState.COMPLETED:
            return ()

        cancelled: list[str] = []
        self._cancel_recursive(
            task_id,
            cancelled,
        )

        return tuple(cancelled)

    def complete(
        self,
        task_id: str,
    ) -> None:
        record = self._require(task_id)

        if record.state is TaskRuntimeState.CANCELLED:
            raise TaskControlError(
                TaskControlCode.CANCELLED,
                "Cancelled task cannot be completed.",
            )

        if record.state is TaskRuntimeState.COMPLETED:
            return

        self._records[task_id] = TaskTreeRecord(
            task=record.task,
            state=TaskRuntimeState.COMPLETED,
        )

    def is_cancelled(
        self,
        task_id: str,
    ) -> bool:
        return (
            self._require(task_id).state
            is TaskRuntimeState.CANCELLED
        )

    def active_count(self) -> int:
        return sum(
            record.state is TaskRuntimeState.ACTIVE
            for record in self._records.values()
        )

    def child_count(
        self,
        task_id: str,
    ) -> int:
        self._require(task_id)
        return len(
            self._children.get(task_id, ())
        )

    def get(
        self,
        task_id: str,
    ) -> TaskTreeRecord | None:
        return self._records.get(task_id)

    def _validate_child_relation(
        self,
        task: OrchestrationTask,
    ) -> None:
        parent_id = task.parent_task_id

        if parent_id is None:
            raise TaskControlError(
                TaskControlCode.INVALID_RELATION,
                "Child task requires parent ID.",
            )

        parent_record = self._records.get(parent_id)

        if parent_record is None:
            raise TaskControlError(
                TaskControlCode.PARENT_NOT_FOUND,
                "Parent task is not registered.",
            )

        if parent_record.state is not TaskRuntimeState.ACTIVE:
            raise TaskControlError(
                TaskControlCode.PARENT_NOT_ACTIVE,
                "Parent task is not active.",
            )

        parent = parent_record.task

        if task.request_id != parent.request_id:
            raise TaskControlError(
                TaskControlCode.INVALID_RELATION,
                "Child request ID must match parent request.",
            )

        if task.depth != parent.depth + 1:
            raise TaskControlError(
                TaskControlCode.INVALID_RELATION,
                "Child depth must be parent depth plus one.",
            )

        if task.expires_at > parent.expires_at:
            raise TaskControlError(
                TaskControlCode.INVALID_RELATION,
                "Child task cannot outlive parent task.",
            )

        if (
            len(self._children.get(parent_id, ()))
            >= self._limits.max_child_tasks
        ):
            raise TaskControlError(
                TaskControlCode.MAX_CHILDREN,
                "Parent reached maximum child task count.",
            )

    def _cancel_recursive(
        self,
        task_id: str,
        cancelled: list[str],
    ) -> None:
        record = self._require(task_id)

        if record.state is TaskRuntimeState.COMPLETED:
            return

        if record.state is not TaskRuntimeState.CANCELLED:
            self._records[task_id] = TaskTreeRecord(
                task=record.task,
                state=TaskRuntimeState.CANCELLED,
            )
            cancelled.append(task_id)

        for child_id in self._children.get(
            task_id,
            (),
        ):
            self._cancel_recursive(
                child_id,
                cancelled,
            )

    def _require(
        self,
        task_id: str,
    ) -> TaskTreeRecord:
        try:
            return self._records[task_id]
        except KeyError as exc:
            raise KeyError(
                f"Unknown task: {task_id!r}."
            ) from exc
