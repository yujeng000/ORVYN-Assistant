"""PHASE 13 tests for bounded delegation and task trees."""

from datetime import UTC, datetime, timedelta

import pytest

from interfaces.orchestration import (
    AIRole,
    DelegationRequest,
    OrchestrationLimits,
    OrchestrationTask,
    TaskPriority,
)
from interfaces.provider import AIMessage
from interfaces.security import PermissionLevel
from orchestration.task_control import (
    TaskControlCode,
    TaskControlError,
    TaskRuntimeState,
    TaskTreeController,
)


NOW = datetime(2026, 9, 26, 16, 0, tzinfo=UTC)


def _task(
    task_id: str,
    *,
    request_id: str = "request-001",
    parent_task_id: str | None = None,
    depth: int = 0,
    expires_at: datetime | None = None,
) -> OrchestrationTask:
    return OrchestrationTask(
        task_id=task_id,
        request_id=request_id,
        role=AIRole.GENERAL,
        objective="Bounded task.",
        input=(
            AIMessage(
                role="user",
                content="Perform task.",
            ),
        ),
        constraints=(),
        priority=TaskPriority.NORMAL,
        created_at=NOW,
        expires_at=(
            expires_at
            if expires_at is not None
            else NOW + timedelta(seconds=30)
        ),
        requested_capabilities=frozenset(),
        parent_task_id=parent_task_id,
        depth=depth,
    )


def _limits(
    *,
    concurrent: int = 4,
    depth: int = 2,
    children: int = 4,
    timeout: float = 60.0,
) -> OrchestrationLimits:
    return OrchestrationLimits(
        max_concurrent_tasks=concurrent,
        max_task_depth=depth,
        max_child_tasks=children,
        task_timeout_seconds=timeout,
    )


def test_root_task_is_admitted() -> None:
    controller = TaskTreeController(
        _limits(),
        clock=lambda: NOW,
    )

    controller.register(
        _task("root"),
    )

    record = controller.get("root")

    assert record is not None
    assert record.state is TaskRuntimeState.ACTIVE
    assert controller.active_count() == 1


def test_duplicate_task_is_rejected() -> None:
    controller = TaskTreeController(
        _limits(),
        clock=lambda: NOW,
    )
    task = _task("root")

    controller.register(task)

    with pytest.raises(TaskControlError) as exc_info:
        controller.register(task)

    assert (
        exc_info.value.code
        is TaskControlCode.DUPLICATE_TASK
    )


def test_expired_task_is_rejected() -> None:
    controller = TaskTreeController(
        _limits(),
        clock=lambda: NOW + timedelta(seconds=31),
    )

    with pytest.raises(TaskControlError) as exc_info:
        controller.register(
            _task("expired"),
        )

    assert exc_info.value.code is TaskControlCode.EXPIRED


def test_task_lifetime_cannot_exceed_timeout_limit() -> None:
    controller = TaskTreeController(
        _limits(timeout=10),
        clock=lambda: NOW,
    )

    with pytest.raises(TaskControlError) as exc_info:
        controller.register(
            _task(
                "too-long",
                expires_at=NOW + timedelta(seconds=11),
            )
        )

    assert (
        exc_info.value.code
        is TaskControlCode.TIMEOUT_LIMIT
    )


def test_max_concurrent_tasks_is_enforced() -> None:
    controller = TaskTreeController(
        _limits(concurrent=1),
        clock=lambda: NOW,
    )

    controller.register(
        _task("task-1"),
    )

    with pytest.raises(TaskControlError) as exc_info:
        controller.register(
            _task("task-2"),
        )

    assert (
        exc_info.value.code
        is TaskControlCode.MAX_CONCURRENT
    )


def test_completed_task_releases_concurrency_slot() -> None:
    controller = TaskTreeController(
        _limits(concurrent=1),
        clock=lambda: NOW,
    )

    controller.register(
        _task("task-1"),
    )
    controller.complete("task-1")

    controller.register(
        _task("task-2"),
    )

    assert controller.active_count() == 1


def test_child_requires_registered_active_parent() -> None:
    controller = TaskTreeController(
        _limits(),
        clock=lambda: NOW,
    )

    with pytest.raises(TaskControlError) as exc_info:
        controller.register(
            _task(
                "child",
                parent_task_id="missing",
                depth=1,
            )
        )

    assert (
        exc_info.value.code
        is TaskControlCode.PARENT_NOT_FOUND
    )


def test_child_request_must_match_parent_request() -> None:
    controller = TaskTreeController(
        _limits(),
        clock=lambda: NOW,
    )

    controller.register(
        _task("root"),
    )

    with pytest.raises(TaskControlError) as exc_info:
        controller.register(
            _task(
                "child",
                request_id="different-request",
                parent_task_id="root",
                depth=1,
            )
        )

    assert (
        exc_info.value.code
        is TaskControlCode.INVALID_RELATION
    )


def test_max_task_depth_is_enforced() -> None:
    controller = TaskTreeController(
        _limits(depth=1),
        clock=lambda: NOW,
    )

    controller.register(
        _task("root"),
    )
    controller.register(
        _task(
            "child",
            parent_task_id="root",
            depth=1,
        )
    )

    with pytest.raises(TaskControlError) as exc_info:
        controller.register(
            _task(
                "grandchild",
                parent_task_id="child",
                depth=2,
            )
        )

    assert (
        exc_info.value.code
        is TaskControlCode.MAX_DEPTH
    )


def test_max_children_is_enforced() -> None:
    controller = TaskTreeController(
        _limits(
            concurrent=10,
            children=1,
        ),
        clock=lambda: NOW,
    )

    controller.register(
        _task("root"),
    )
    controller.register(
        _task(
            "child-1",
            parent_task_id="root",
            depth=1,
        )
    )

    with pytest.raises(TaskControlError) as exc_info:
        controller.register(
            _task(
                "child-2",
                parent_task_id="root",
                depth=1,
            )
        )

    assert (
        exc_info.value.code
        is TaskControlCode.MAX_CHILDREN
    )


def test_delegation_cannot_outlive_parent() -> None:
    controller = TaskTreeController(
        _limits(),
        clock=lambda: NOW,
    )
    parent = _task(
        "root",
        expires_at=NOW + timedelta(seconds=30),
    )

    delegation = DelegationRequest(
        parent_task_id="root",
        child_task_id="child",
        request_id="request-001",
        role=AIRole.CODING,
        scope=frozenset(
            {
                "code.review",
            }
        ),
        created_at=NOW,
        expires_at=NOW + timedelta(seconds=31),
        parent_permission=PermissionLevel.BASIC,
        requested_permission=PermissionLevel.BASIC,
        child_depth=1,
    )

    with pytest.raises(TaskControlError) as exc_info:
        controller.validate_delegation(
            parent=parent,
            delegation=delegation,
        )

    assert (
        exc_info.value.code
        is TaskControlCode.INVALID_RELATION
    )


def test_delegation_depth_is_bounded() -> None:
    controller = TaskTreeController(
        _limits(depth=0),
        clock=lambda: NOW,
    )
    parent = _task("root")

    delegation = DelegationRequest(
        parent_task_id="root",
        child_task_id="child",
        request_id="request-001",
        role=AIRole.CODING,
        scope=frozenset(),
        created_at=NOW,
        expires_at=NOW + timedelta(seconds=20),
        parent_permission=PermissionLevel.BASIC,
        requested_permission=PermissionLevel.BASIC,
        child_depth=1,
    )

    with pytest.raises(TaskControlError) as exc_info:
        controller.validate_delegation(
            parent=parent,
            delegation=delegation,
        )

    assert (
        exc_info.value.code
        is TaskControlCode.MAX_DEPTH
    )


def test_cancelling_parent_cancels_descendants() -> None:
    controller = TaskTreeController(
        _limits(concurrent=10),
        clock=lambda: NOW,
    )

    controller.register(
        _task("root"),
    )
    controller.register(
        _task(
            "child",
            parent_task_id="root",
            depth=1,
        )
    )
    controller.register(
        _task(
            "grandchild",
            parent_task_id="child",
            depth=2,
        )
    )

    cancelled = controller.cancel("root")

    assert cancelled == (
        "root",
        "child",
        "grandchild",
    )
    assert controller.is_cancelled("root")
    assert controller.is_cancelled("child")
    assert controller.is_cancelled("grandchild")
    assert controller.active_count() == 0


def test_cancelled_parent_cannot_receive_new_child() -> None:
    controller = TaskTreeController(
        _limits(),
        clock=lambda: NOW,
    )

    controller.register(
        _task("root"),
    )
    controller.cancel("root")

    with pytest.raises(TaskControlError) as exc_info:
        controller.register(
            _task(
                "child",
                parent_task_id="root",
                depth=1,
            )
        )

    assert (
        exc_info.value.code
        is TaskControlCode.PARENT_NOT_ACTIVE
    )


def test_cancelled_task_cannot_complete() -> None:
    controller = TaskTreeController(
        _limits(),
        clock=lambda: NOW,
    )

    controller.register(
        _task("root"),
    )
    controller.cancel("root")

    with pytest.raises(TaskControlError) as exc_info:
        controller.complete("root")

    assert (
        exc_info.value.code
        is TaskControlCode.CANCELLED
    )
