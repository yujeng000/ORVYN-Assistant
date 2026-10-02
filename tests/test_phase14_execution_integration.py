"""PHASE 14 Tool/Agent/Privilege integration tests."""

from datetime import UTC, datetime, timedelta

from agents.capabilities import CapabilityRisk
from home_server.controlled_actions import (
    ControlledActionStatus,
    ControlledPcActionResult,
)
from interfaces.agent import AgentAuthenticationMetadata
from interfaces.master_ai import (
    MasterAIParameter,
    MasterAIRequest,
    PlannedTask,
    PlanStepKind,
)
from interfaces.orchestration import (
    AIRole,
    OrchestrationResult,
    OrchestrationStatus,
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
    PrivilegeActionBinding,
    PrivilegeBindingRegistry,
    StepExecutionStatus,
)
from security.privilege.contracts import (
    PrivilegeLevel,
    PrivilegeResult,
    PrivilegeStatus,
)
from tool_runtime.contracts import (
    ToolResult,
    ToolResultStatus,
    ToolValue,
)

NOW = datetime(2026, 10, 2, 18, 0, tzinfo=UTC)


class AIStub:
    def execute(
        self,
        task,
        *,
        caller,
        approval_id=None,
    ):
        return OrchestrationResult(
            task_id=task.task_id,
            provider_id="provider-1",
            role=task.role,
            status=OrchestrationStatus.COMPLETED,
            output="AI response",
            error=None,
            created_at=NOW,
            completed_at=NOW + timedelta(seconds=1),
        )


class ToolGatewayStub:
    def __init__(self):
        self.request = None

    def submit(self, request):
        self.request = request

        return ToolResult(
            protocol_version="1",
            request_id=request.request_id,
            tool_id=request.tool_id,
            status=ToolResultStatus.SUCCESS,
            timestamp=NOW,
            output=(
                ToolValue(
                    name="status",
                    value="ok",
                ),
            ),
        )


class PcRouterStub:
    def __init__(self):
        self.request = None
        self.identity = None

    def execute(
        self,
        request,
        *,
        caller_identity,
    ):
        self.request = request
        self.identity = caller_identity

        return ControlledPcActionResult(
            request_id=request.request_id,
            agent_id=request.agent_id,
            status=ControlledActionStatus.COMPLETED,
            timestamp=NOW,
            result=(
                ToolValue(
                    name="opened",
                    value=True,
                ),
            ),
        )


class AgentAuthStub:
    def resolve(self, agent_id):
        return AgentAuthenticationMetadata(
            scheme="test",
            credential_id=f"credential:{agent_id}",
            assertion_id="assertion-1",
        )


class PrivilegeBrokerStub:
    def __init__(self):
        self.request = None
        self.identity = None

    def submit(
        self,
        request,
        *,
        caller_identity,
    ):
        self.request = request
        self.identity = caller_identity

        return PrivilegeResult(
            request_id=request.request_id,
            status=PrivilegeStatus.PENDING,
            timestamp=NOW,
        )


def _identity():
    return RequestIdentity(
        principal_id="controller-1",
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.BASIC,
    )


def _master_request():
    return MasterAIRequest(
        request_id="request-1",
        conversation_id="conversation-1",
        controller_id="controller-1",
        identity=_identity(),
        text="test",
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=1),
    )


def _task(task_id="task-1"):
    return OrchestrationTask(
        task_id=task_id,
        request_id="request-1",
        role=AIRole.GENERAL,
        objective="test",
        input=(
            AIMessage(
                role="user",
                content="test",
            ),
        ),
        constraints=(),
        priority=TaskPriority.NORMAL,
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=1),
        requested_capabilities=frozenset(),
    )


def test_tool_step_flows_through_tool_gateway():
    gateway = ToolGatewayStub()

    executor = MasterAIStepExecutor(
        orchestrator=AIStub(),
        tool_gateway=gateway,  # type: ignore[arg-type]
        clock=lambda: NOW,
    )

    planned = PlannedTask(
        task_id="task-tool",
        role=AIRole.GENERAL,
        objective="Get status.",
        kind=PlanStepKind.TOOL,
        tool_id="system.info",
    )

    result = executor.execute(
        request=_master_request(),
        planned=planned,
        task=_task("task-tool"),
    )

    assert result.status is StepExecutionStatus.COMPLETED
    assert gateway.request is not None
    assert gateway.request.tool_id == "system.info"
    assert gateway.request.caller == _identity()


def test_pc_action_flows_through_controlled_router():
    router = PcRouterStub()

    executor = MasterAIStepExecutor(
        orchestrator=AIStub(),
        pc_router=router,  # type: ignore[arg-type]
        agent_authentication=AgentAuthStub(),
        clock=lambda: NOW,
    )

    url = "https://www.youtube.com"

    planned = PlannedTask(
        task_id="task-pc",
        role=AIRole.GENERAL,
        objective="Open YouTube.",
        kind=PlanStepKind.PC_AGENT,
        requested_capabilities=frozenset(
            {"browser.open_url"}
        ),
        tool_id="browser.open_url",
        target_agent_id="PC-01",
        target=url,
        parameters=(
            MasterAIParameter(
                name="url",
                value=url,
            ),
        ),
    )

    result = executor.execute(
        request=_master_request(),
        planned=planned,
        task=_task("task-pc"),
    )

    assert result.status is StepExecutionStatus.COMPLETED
    assert router.request is not None
    assert router.request.agent_id == "PC-01"
    assert router.request.target == url
    assert router.identity == _identity()


def test_privilege_step_only_submits_to_privilege_broker():
    broker = PrivilegeBrokerStub()
    bindings = PrivilegeBindingRegistry()

    bindings.register(
        PrivilegeActionBinding(
            tool_id="tool.sensitive.execute",
            capability="tool.sensitive.execute",
            risk_level=tuple(CapabilityRisk)[-1],
            privilege_level=PrivilegeLevel.ADMIN,
            approval_required=True,
        )
    )

    executor = MasterAIStepExecutor(
        orchestrator=AIStub(),
        privilege_broker=broker,  # type: ignore[arg-type]
        privilege_bindings=bindings,
        clock=lambda: NOW,
    )

    planned = PlannedTask(
        task_id="P10-test",
        role=AIRole.GENERAL,
        objective="Run privileged action.",
        kind=PlanStepKind.PRIVILEGE,
        tool_id="tool.sensitive.execute",
        target="local",
        parameters=(
            MasterAIParameter(
                name="operation",
                value="test",
            ),
        ),
    )

    result = executor.execute(
        request=_master_request(),
        planned=planned,
        task=_task("P10-test"),
    )

    assert (
        result.status
        is StepExecutionStatus.WAITING_APPROVAL
    )
    assert broker.request is not None
    assert broker.request.request_id == "P10-test"
    assert broker.request.controller_id == "controller-1"
    assert broker.request.approval_required is True


def test_missing_privilege_binding_denies_fail_closed():
    executor = MasterAIStepExecutor(
        orchestrator=AIStub(),
        privilege_broker=PrivilegeBrokerStub(),  # type: ignore[arg-type]
        privilege_bindings=PrivilegeBindingRegistry(),
        clock=lambda: NOW,
    )

    planned = PlannedTask(
        task_id="task-priv",
        role=AIRole.GENERAL,
        objective="Attempt.",
        kind=PlanStepKind.PRIVILEGE,
        tool_id="unknown.admin",
        target="local",
    )

    result = executor.execute(
        request=_master_request(),
        planned=planned,
        task=_task("task-priv"),
    )

    assert result.status is StepExecutionStatus.DENIED
