"""PHASE 14 Master AI contract tests."""

from datetime import UTC, datetime, timedelta

import pytest

from interfaces.master_ai import (
    MasterAIMode,
    MasterAIRequest,
    MasterAIResult,
    MasterAIStatus,
    PlannedTask,
    PlanStepKind,
    TaskPlan,
)
from interfaces.orchestration import AIRole
from interfaces.security import (
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)

NOW = datetime(2026, 10, 2, 16, 0, tzinfo=UTC)


def _identity() -> RequestIdentity:
    return RequestIdentity(
        principal_id="controller-1",
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.BASIC,
    )


def test_master_ai_request_binds_controller_identity() -> None:
    request = MasterAIRequest(
        request_id="request-1",
        conversation_id="conversation-1",
        controller_id="controller-1",
        identity=_identity(),
        text="Help with this task.",
        created_at=NOW,
        expires_at=NOW + timedelta(seconds=30),
    )

    assert request.mode is MasterAIMode.SINGLE_AI


def test_master_ai_request_rejects_identity_mismatch() -> None:
    with pytest.raises(ValueError):
        MasterAIRequest(
            request_id="request-1",
            conversation_id="conversation-1",
            controller_id="different-controller",
            identity=_identity(),
            text="Help.",
            created_at=NOW,
            expires_at=NOW + timedelta(seconds=30),
        )


def test_pc_agent_plan_requires_target_and_tool() -> None:
    with pytest.raises(ValueError):
        PlannedTask(
            task_id="task-1",
            role=AIRole.GENERAL,
            objective="Open something.",
            kind=PlanStepKind.PC_AGENT,
            tool_id="browser.open_url",
        )


def test_task_plan_requires_unique_task_ids() -> None:
    task = PlannedTask(
        task_id="task-1",
        role=AIRole.GENERAL,
        objective="Answer.",
        kind=PlanStepKind.AI_TASK,
    )

    with pytest.raises(ValueError):
        TaskPlan(
            plan_id="plan-1",
            request_id="request-1",
            mode=MasterAIMode.SINGLE_AI,
            tasks=(task, task),
            created_at=NOW,
            expires_at=NOW + timedelta(seconds=30),
        )


def test_parent_must_precede_child() -> None:
    child = PlannedTask(
        task_id="child",
        role=AIRole.CODING,
        objective="Child.",
        kind=PlanStepKind.AI_TASK,
        parent_task_id="parent",
    )
    parent = PlannedTask(
        task_id="parent",
        role=AIRole.GENERAL,
        objective="Parent.",
        kind=PlanStepKind.AI_TASK,
    )

    with pytest.raises(ValueError):
        TaskPlan(
            plan_id="plan-1",
            request_id="request-1",
            mode=MasterAIMode.MULTI_AI,
            tasks=(child, parent),
            created_at=NOW,
            expires_at=NOW + timedelta(seconds=30),
        )


def test_completed_master_ai_result_requires_text() -> None:
    with pytest.raises(ValueError):
        MasterAIResult(
            request_id="request-1",
            plan_id="plan-1",
            status=MasterAIStatus.COMPLETED,
            text=None,
            created_at=NOW,
            completed_at=NOW + timedelta(seconds=1),
        )
