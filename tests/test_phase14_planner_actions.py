"""PHASE 14 deterministic command planning tests."""

from datetime import UTC, datetime, timedelta

from interfaces.master_ai import (
    MasterAIMode,
    MasterAIRequest,
    PlanStepKind,
)
from interfaces.security import (
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from master_ai.planner import DefaultTaskPlanner

NOW = datetime(2026, 10, 2, 18, 0, tzinfo=UTC)


class Ids:
    def __init__(self):
        self.value = 0

    def __call__(self):
        self.value += 1
        return f"id-{self.value}"


def _request(text):
    identity = RequestIdentity(
        principal_id="controller-1",
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.BASIC,
    )

    return MasterAIRequest(
        request_id="request-1",
        conversation_id="conversation-1",
        controller_id="controller-1",
        identity=identity,
        text=text,
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=1),
        mode=MasterAIMode.SINGLE_AI,
    )


def test_open_youtube_on_pc_routes_to_pc_agent_step():
    planner = DefaultTaskPlanner(
        clock=lambda: NOW,
        id_factory=Ids(),
    )

    plan = planner.plan(
        _request("buka YouTube di PC-01")
    )

    assert len(plan.tasks) == 1

    step = plan.tasks[0]

    assert step.kind is PlanStepKind.PC_AGENT
    assert step.tool_id == "browser.open_url"
    assert step.target_agent_id == "PC-01"
    assert step.target == "https://www.youtube.com"


def test_system_status_routes_to_tool_step():
    planner = DefaultTaskPlanner(
        clock=lambda: NOW,
        id_factory=Ids(),
    )

    plan = planner.plan(
        _request("cek status sistem")
    )

    assert plan.tasks[0].kind is PlanStepKind.TOOL
    assert plan.tasks[0].tool_id == "system.info"


def test_admin_action_routes_to_privilege_step():
    planner = DefaultTaskPlanner(
        clock=lambda: NOW,
        id_factory=Ids(),
    )

    plan = planner.plan(
        _request("jalankan action yang membutuhkan admin")
    )

    assert plan.tasks[0].kind is PlanStepKind.PRIVILEGE
    assert (
        plan.tasks[0].tool_id
        == "tool.sensitive.execute"
    )
