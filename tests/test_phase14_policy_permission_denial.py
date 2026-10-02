"""PHASE 14 coordinator honors existing tool denials."""

from datetime import UTC, datetime, timedelta

from interfaces.master_ai import (
    MasterAIRequest,
    PlannedTask,
    PlanStepKind,
)
from interfaces.orchestration import (
    AIRole,
    OrchestrationTask,
    TaskPriority,
)
from interfaces.provider import AIMessage
from interfaces.security import (
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from master_ai.execution import (
    MasterAIStepExecutor,
    StepExecutionStatus,
)
from tool_runtime.contracts import (
    ToolErrorCode,
    ToolResult,
    ToolResultStatus,
)

NOW = datetime(2026, 10, 2, 22, 0, tzinfo=UTC)


class NeverAI:
    def execute(self, *args, **kwargs):
        raise AssertionError("AI path should not execute.")


class DeniedGateway:
    def __init__(self, code):
        self.code = code

    def submit(self, request):
        return ToolResult(
            protocol_version="1",
            request_id=request.request_id,
            tool_id=request.tool_id,
            status=ToolResultStatus.DENIED,
            timestamp=NOW,
            error_code=self.code,
            error_message="Denied by existing boundary.",
        )


def _identity():
    return RequestIdentity(
        principal_id="controller-1",
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.BASIC,
    )


def _request():
    return MasterAIRequest(
        request_id="request-1",
        conversation_id="conversation-1",
        controller_id="controller-1",
        identity=_identity(),
        text="run tool",
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=1),
    )


def _task():
    return OrchestrationTask(
        task_id="tool-task",
        request_id="request-1",
        role=AIRole.GENERAL,
        objective="run tool",
        input=(
            AIMessage(
                role="user",
                content="run tool",
            ),
        ),
        constraints=(),
        priority=TaskPriority.NORMAL,
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=1),
        requested_capabilities=frozenset(),
    )


def _planned():
    return PlannedTask(
        task_id="tool-task",
        role=AIRole.GENERAL,
        objective="run tool",
        kind=PlanStepKind.TOOL,
        tool_id="system.info",
    )


def test_policy_denial_remains_denied():
    executor = MasterAIStepExecutor(
        orchestrator=NeverAI(),
        tool_gateway=DeniedGateway(
            ToolErrorCode.AUTHORIZATION_DENIED
        ),  # type: ignore[arg-type]
        clock=lambda: NOW,
    )

    result = executor.execute(
        request=_request(),
        planned=_planned(),
        task=_task(),
    )

    assert result.status is StepExecutionStatus.DENIED


def test_permission_capability_denial_remains_denied():
    executor = MasterAIStepExecutor(
        orchestrator=NeverAI(),
        tool_gateway=DeniedGateway(
            ToolErrorCode.CAPABILITY_DENIED
        ),  # type: ignore[arg-type]
        clock=lambda: NOW,
    )

    result = executor.execute(
        request=_request(),
        planned=_planned(),
        task=_task(),
    )

    assert result.status is StepExecutionStatus.DENIED
