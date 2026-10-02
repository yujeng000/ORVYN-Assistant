"""Security-preserving PHASE 14 step execution adapters."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol

from agents.capabilities import CapabilityRisk
from home_server.controlled_actions import (
    ControlledActionStatus,
    ControlledPcActionRequest,
    ControlledPcActionRouter,
)
from interfaces.agent import AgentAuthenticationMetadata
from interfaces.master_ai import (
    MasterAIRequest,
    PlannedTask,
    PlanStepKind,
)
from interfaces.orchestration import (
    OrchestrationResult,
    OrchestrationStatus,
    OrchestrationTask,
)
from interfaces.security import RequestIdentity
from security.privilege.broker import PrivilegeBroker
from security.privilege.contracts import (
    PrivilegeLevel,
    PrivilegeRequest,
    PrivilegeScopeItem,
    PrivilegeStatus,
)
from tool_runtime.adapters import ProviderToolRequestBuilder
from tool_runtime.contracts import (
    ToolResultStatus,
    ToolValue,
)
from tool_runtime.gateway import ToolGateway


def _utc_now() -> datetime:
    return datetime.now(UTC)


class StepExecutionStatus(StrEnum):
    COMPLETED = "completed"
    WAITING_APPROVAL = "waiting_approval"
    DENIED = "denied"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class StepExecutionResult:
    task_id: str
    status: StepExecutionStatus
    text: str | None = None
    provider_id: str | None = None
    request_id: str | None = None
    error: str | None = None


class AIExecutionBoundary(Protocol):
    def execute(
        self,
        task: OrchestrationTask,
        *,
        caller: RequestIdentity,
        approval_id: str | None = None,
    ) -> OrchestrationResult:
        ...


class KnowledgeExecutionBoundary(Protocol):
    """Restricted knowledge execution boundary."""

    def execute(
        self,
        *,
        request: MasterAIRequest,
        planned: PlannedTask,
    ) -> StepExecutionResult:
        ...


class AgentAuthenticationResolver(Protocol):
    def resolve(
        self,
        agent_id: str,
    ) -> AgentAuthenticationMetadata:
        ...


@dataclass(frozen=True, slots=True)
class PrivilegeActionBinding:
    tool_id: str
    capability: str
    risk_level: CapabilityRisk
    privilege_level: PrivilegeLevel
    approval_required: bool

    def __post_init__(self) -> None:
        for name, value in (
            ("tool_id", self.tool_id),
            ("capability", self.capability),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be normalized."
                )


class PrivilegeBindingRegistry:
    """Configuration-only privilege metadata. It grants no authority."""

    def __init__(self) -> None:
        self._bindings: dict[
            str,
            PrivilegeActionBinding,
        ] = {}

    def register(
        self,
        binding: PrivilegeActionBinding,
    ) -> None:
        if binding.tool_id in self._bindings:
            raise ValueError(
                "privilege tool binding already registered."
            )

        self._bindings[binding.tool_id] = binding

    def get(
        self,
        tool_id: str,
    ) -> PrivilegeActionBinding | None:
        return self._bindings.get(tool_id)


class MasterAIStepExecutor:
    """Route plan steps only into existing secured boundaries."""

    def __init__(
        self,
        *,
        orchestrator: AIExecutionBoundary,
        knowledge_gateway: KnowledgeExecutionBoundary | None = None,
        tool_gateway: ToolGateway | None = None,
        pc_router: ControlledPcActionRouter | None = None,
        privilege_broker: PrivilegeBroker | None = None,
        privilege_bindings: PrivilegeBindingRegistry | None = None,
        agent_authentication: AgentAuthenticationResolver | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._orchestrator = orchestrator
        self._knowledge_gateway = knowledge_gateway
        self._tool_gateway = tool_gateway
        self._pc_router = pc_router
        self._privilege_broker = privilege_broker
        self._privilege_bindings = privilege_bindings
        self._agent_authentication = agent_authentication
        self._clock = clock
        self._tool_request_builder = ProviderToolRequestBuilder()

    def execute(
        self,
        *,
        request: MasterAIRequest,
        planned: PlannedTask,
        task: OrchestrationTask,
    ) -> StepExecutionResult:
        if planned.kind is PlanStepKind.AI_TASK:
            return self._execute_ai(
                request=request,
                task=task,
            )

        if planned.kind is PlanStepKind.KNOWLEDGE:
            if self._knowledge_gateway is None:
                return self._unavailable(
                    planned,
                    "Knowledge integration is not configured.",
                )

            return self._knowledge_gateway.execute(
                request=request,
                planned=planned,
            )

        if planned.kind is PlanStepKind.TOOL:
            return self._execute_tool(
                request=request,
                planned=planned,
            )

        if planned.kind is PlanStepKind.PC_AGENT:
            return self._execute_pc_action(
                request=request,
                planned=planned,
            )

        if planned.kind is PlanStepKind.PRIVILEGE:
            return self._execute_privilege(
                request=request,
                planned=planned,
            )

        return StepExecutionResult(
            task_id=planned.task_id,
            status=StepExecutionStatus.DENIED,
            error="Unknown Master AI plan step.",
        )

    def _execute_ai(
        self,
        *,
        request: MasterAIRequest,
        task: OrchestrationTask,
    ) -> StepExecutionResult:
        result = self._orchestrator.execute(
            task,
            caller=request.identity,
        )

        status = {
            OrchestrationStatus.COMPLETED:
                StepExecutionStatus.COMPLETED,
            OrchestrationStatus.REJECTED:
                StepExecutionStatus.DENIED,
            OrchestrationStatus.TIMEOUT:
                StepExecutionStatus.TIMEOUT,
            OrchestrationStatus.CANCELLED:
                StepExecutionStatus.CANCELLED,
        }.get(
            result.status,
            StepExecutionStatus.FAILED,
        )

        return StepExecutionResult(
            task_id=task.task_id,
            status=status,
            text=result.output,
            provider_id=result.provider_id,
            error=result.error,
        )

    def _execute_tool(
        self,
        *,
        request: MasterAIRequest,
        planned: PlannedTask,
    ) -> StepExecutionResult:
        if (
            self._tool_gateway is None
            or planned.tool_id is None
        ):
            return self._unavailable(
                planned,
                "Tool integration is not configured.",
            )

        tool_request = self._tool_request_builder.build(
            protocol_version="1",
            request_id=planned.task_id,
            caller=request.identity,
            tool_id=planned.tool_id,
            timestamp=self._clock(),
            inputs=tuple(
                ToolValue(
                    name=item.name,
                    value=item.value,
                )
                for item in planned.parameters
            ),
        )

        result = self._tool_gateway.submit(
            tool_request
        )

        if result.status is ToolResultStatus.SUCCESS:
            return StepExecutionResult(
                task_id=planned.task_id,
                status=StepExecutionStatus.COMPLETED,
                text=self._tool_text(result.output),
            )

        if result.status is ToolResultStatus.DENIED:
            status = StepExecutionStatus.DENIED
        else:
            status = StepExecutionStatus.FAILED

        return StepExecutionResult(
            task_id=planned.task_id,
            status=status,
            error=(
                result.error_message
                or "Tool execution failed."
            ),
        )

    def _execute_pc_action(
        self,
        *,
        request: MasterAIRequest,
        planned: PlannedTask,
    ) -> StepExecutionResult:
        if (
            self._pc_router is None
            or self._agent_authentication is None
            or planned.tool_id is None
            or planned.target_agent_id is None
            or planned.target is None
        ):
            return self._unavailable(
                planned,
                "PC Agent integration is not configured.",
            )

        try:
            authentication = (
                self._agent_authentication.resolve(
                    planned.target_agent_id
                )
            )
        except Exception:
            return StepExecutionResult(
                task_id=planned.task_id,
                status=StepExecutionStatus.DENIED,
                error="Agent authentication resolution failed.",
            )

        capability = (
            next(
                iter(planned.requested_capabilities),
                planned.tool_id,
            )
        )

        pc_request = ControlledPcActionRequest(
            protocol_version="1",
            request_id=planned.task_id,
            controller_id=request.controller_id,
            agent_id=planned.target_agent_id,
            tool_id=planned.tool_id,
            capability=capability,
            target=planned.target,
            payload=tuple(
                ToolValue(
                    name=item.name,
                    value=item.value,
                )
                for item in planned.parameters
            ),
            created_at=self._clock(),
            expires_at=request.expires_at,
            agent_authentication=authentication,
        )

        result = self._pc_router.execute(
            pc_request,
            caller_identity=request.identity,
        )

        if result.status is ControlledActionStatus.COMPLETED:
            return StepExecutionResult(
                task_id=planned.task_id,
                status=StepExecutionStatus.COMPLETED,
                text=self._tool_text(result.result),
            )

        if result.status is ControlledActionStatus.EXPIRED:
            status = StepExecutionStatus.TIMEOUT
        elif result.status is ControlledActionStatus.REJECTED:
            status = StepExecutionStatus.DENIED
        else:
            status = StepExecutionStatus.FAILED

        return StepExecutionResult(
            task_id=planned.task_id,
            status=status,
            error=(
                result.error
                or "Controlled PC action failed."
            ),
        )

    def _execute_privilege(
        self,
        *,
        request: MasterAIRequest,
        planned: PlannedTask,
    ) -> StepExecutionResult:
        if (
            self._privilege_broker is None
            or self._privilege_bindings is None
            or planned.tool_id is None
            or planned.target is None
        ):
            return self._unavailable(
                planned,
                "Privilege integration is not configured.",
            )

        binding = self._privilege_bindings.get(
            planned.tool_id
        )

        if binding is None:
            return StepExecutionResult(
                task_id=planned.task_id,
                status=StepExecutionStatus.DENIED,
                error="Privilege action has no trusted binding.",
            )

        agent_id = (
            planned.target_agent_id
            or "local"
        )

        privilege_request = PrivilegeRequest(
            protocol_version="1",
            request_id=planned.task_id,
            agent_id=agent_id,
            controller_id=request.controller_id,
            tool_id=binding.tool_id,
            requested_capability=binding.capability,
            risk_level=binding.risk_level,
            privilege_level=binding.privilege_level,
            reason=planned.objective,
            target=planned.target,
            action_description=planned.objective,
            scope=tuple(
                PrivilegeScopeItem(
                    name=item.name,
                    value=item.value,
                )
                for item in planned.parameters
            ),
            created_at=self._clock(),
            expires_at=request.expires_at,
            approval_required=binding.approval_required,
        )

        result = self._privilege_broker.submit(
            privilege_request,
            caller_identity=request.identity,
        )

        if result.status is PrivilegeStatus.PENDING:
            return StepExecutionResult(
                task_id=planned.task_id,
                request_id=result.request_id,
                status=StepExecutionStatus.WAITING_APPROVAL,
                text=(
                    "Privileged action requires explicit "
                    f"approval for request {result.request_id}."
                ),
            )

        if result.status is PrivilegeStatus.APPROVED:
            return StepExecutionResult(
                task_id=planned.task_id,
                request_id=result.request_id,
                status=StepExecutionStatus.COMPLETED,
                text=(
                    "Privileged request approved and "
                    "awaiting scoped execution."
                ),
            )

        if result.status is PrivilegeStatus.EXPIRED:
            status = StepExecutionStatus.TIMEOUT
        elif result.status is PrivilegeStatus.DENIED:
            status = StepExecutionStatus.DENIED
        else:
            status = StepExecutionStatus.FAILED

        return StepExecutionResult(
            task_id=planned.task_id,
            request_id=result.request_id,
            status=status,
            error=(
                result.error
                or "Privilege request failed."
            ),
        )

    @staticmethod
    def _tool_text(
        values: tuple[ToolValue, ...],
    ) -> str:
        if not values:
            return "Action completed."

        return "; ".join(
            f"{item.name}={item.value}"
            for item in values
        )

    @staticmethod
    def _unavailable(
        planned: PlannedTask,
        message: str,
    ) -> StepExecutionResult:
        return StepExecutionResult(
            task_id=planned.task_id,
            status=StepExecutionStatus.DENIED,
            error=message,
        )
