"""PHASE 14 Master AI coordination service."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol

from interfaces.master_ai import (
    MasterAIRequest,
    MasterAIResult,
    MasterAIStatus,
    TaskPlan,
)
from interfaces.orchestration import (
    DelegationRequest,
    OrchestrationResult,
    OrchestrationStatus,
    OrchestrationTask,
    TaskPriority,
)
from interfaces.provider import AIMessage
from master_ai.audit import (
    MasterAIAuditEvent,
    MasterAIAuditEventType,
    MasterAIAuditSink,
)
from master_ai.conversation import (
    ConversationContextStore,
)
from master_ai.execution import (
    MasterAIStepExecutor,
    StepExecutionStatus,
)
from master_ai.planner import TaskPlanner
from master_ai.safety import (
    MasterAIRequestGuard,
    MasterAISecretError,
)
from master_ai.validation import (
    MasterAIResultValidationCode,
    MasterAIResultValidationError,
    MasterAIResultValidator,
    StrictMasterAIResultValidator,
)
from memory.context import BuiltContext
from memory.contracts import TemporaryContext
from orchestration.task_control import (
    TaskControlError,
    TaskTreeController,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class MasterAIOrchestrationBoundary(Protocol):
    def execute(
        self,
        task: OrchestrationTask,
        *,
        caller: object,
        approval_id: str | None = None,
    ) -> OrchestrationResult:
        ...


class MasterAIContextBoundary(Protocol):
    def build(
        self,
        *,
        request_id: str,
        identity: object,
        query: str,
        temporary_context: tuple[TemporaryContext, ...] = (),
    ) -> BuiltContext:
        ...


class MasterAIKnowledgeContext(Protocol):
    @property
    def temporary_context(
        self,
    ) -> tuple[TemporaryContext, ...]:
        ...

    @property
    def truncated(self) -> bool:
        ...


class MasterAIKnowledgeContextBoundary(Protocol):
    def build(
        self,
        *,
        request_id: str,
        identity: object,
        query: str,
    ) -> MasterAIKnowledgeContext:
        ...


class MasterAIAuditError(RuntimeError):
    pass


class MasterAIService:
    """Coordinate plans while preserving existing security boundaries."""

    def __init__(
        self,
        *,
        planner: TaskPlanner,
        orchestrator: MasterAIOrchestrationBoundary,
        task_tree: TaskTreeController,
        audit: MasterAIAuditSink,
        context_builder: MasterAIContextBoundary | None = None,
        knowledge_context_builder: MasterAIKnowledgeContextBoundary | None = None,
        conversation_context: ConversationContextStore | None = None,
        step_executor: MasterAIStepExecutor | None = None,
        request_guard: MasterAIRequestGuard | None = None,
        result_validator: MasterAIResultValidator | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._planner = planner
        self._orchestrator = orchestrator
        self._task_tree = task_tree
        self._audit = audit
        self._context_builder = context_builder
        self._knowledge_context_builder = knowledge_context_builder
        self._conversation_context = conversation_context
        self._step_executor = step_executor
        self._request_guard = (
            request_guard
            or MasterAIRequestGuard()
        )
        self._result_validator = (
            result_validator
            or StrictMasterAIResultValidator()
        )
        self._clock = clock
        self._cancelled_requests: set[str] = set()
        self._request_tasks: dict[str, tuple[str, ...]] = {}

    def execute(
        self,
        request: MasterAIRequest,
    ) -> MasterAIResult:
        self._record(
            request=request,
            event_type=MasterAIAuditEventType.RECEIVED,
            status=MasterAIStatus.RECEIVED,
        )

        try:
            self._request_guard.validate(
                request
            )
        except MasterAISecretError:
            return self._final(
                request=request,
                plan=None,
                status=MasterAIStatus.REJECTED,
                text=None,
                error="Master AI request rejected by secret safety.",
                error_code="SECRET_REJECTED",
            )

        if self._clock() >= request.expires_at:
            return self._final(
                request=request,
                plan=None,
                status=MasterAIStatus.TIMEOUT,
                text=None,
                error="Master AI request expired.",
                error_code="REQUEST_EXPIRED",
            )

        if request.request_id in self._cancelled_requests:
            return self._final(
                request=request,
                plan=None,
                status=MasterAIStatus.CANCELLED,
                text=None,
                error="Master AI request was cancelled.",
                error_code="CANCELLED",
            )

        try:
            plan = self._planner.plan(request)
        except TimeoutError:
            return self._final(
                request=request,
                plan=None,
                status=MasterAIStatus.TIMEOUT,
                text=None,
                error="Task planning timed out.",
                error_code="PLANNING_TIMEOUT",
            )
        except Exception:
            return self._final(
                request=request,
                plan=None,
                status=MasterAIStatus.FAILED,
                text=None,
                error="Task planning failed.",
                error_code="PLANNING_FAILED",
            )

        self._record(
            request=request,
            event_type=MasterAIAuditEventType.PLANNED,
            status=MasterAIStatus.PLANNING,
            plan_id=plan.plan_id,
        )

        try:
            orchestration_tasks = self._admit_plan(
                request=request,
                plan=plan,
            )
        except (TaskControlError, ValueError):
            return self._final(
                request=request,
                plan=plan,
                status=MasterAIStatus.REJECTED,
                text=None,
                error="Task plan rejected by resource controls.",
                error_code="PLAN_REJECTED",
            )

        self._request_tasks[request.request_id] = tuple(
            task.task_id
            for task in orchestration_tasks
        )

        outputs: list[str] = []

        planned_by_id = {
            item.task_id: item
            for item in plan.tasks
        }

        for task in orchestration_tasks:
            if request.request_id in self._cancelled_requests:
                self._cancel_task_if_possible(
                    task.task_id
                )

                return self._final(
                    request=request,
                    plan=plan,
                    status=MasterAIStatus.CANCELLED,
                    text=None,
                    error="Master AI request cancelled.",
                    error_code="CANCELLED",
                )

            if self._clock() >= request.expires_at:
                self._cancel_remaining(
                    orchestration_tasks
                )

                return self._final(
                    request=request,
                    plan=plan,
                    status=MasterAIStatus.TIMEOUT,
                    text=None,
                    error="Master AI request timed out.",
                    error_code="REQUEST_TIMEOUT",
                )

            planned = planned_by_id[
                task.task_id
            ]

            step_status: StepExecutionStatus
            step_text: str | None
            provider_id: str | None
            step_error: str | None

            if self._step_executor is None:
                result = self._orchestrator.execute(
                    task,
                    caller=request.identity,
                )

                step_status = {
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

                step_text = result.output
                provider_id = result.provider_id
                step_error = result.error
            else:
                step = self._step_executor.execute(
                    request=request,
                    planned=planned,
                    task=task,
                )
                step_status = step.status
                step_text = step.text
                provider_id = step.provider_id
                step_error = step.error

            if step_status is StepExecutionStatus.COMPLETED:
                self._task_tree.complete(
                    task.task_id
                )

                if step_text is not None:
                    outputs.append(step_text)

                self._record(
                    request=request,
                    event_type=(
                        MasterAIAuditEventType.TASK_COMPLETED
                    ),
                    status=MasterAIStatus.RUNNING,
                    plan_id=plan.plan_id,
                    task_id=task.task_id,
                    provider_id=provider_id,
                )
                continue

            if (
                step_status
                is StepExecutionStatus.WAITING_APPROVAL
            ):
                return self._final(
                    request=request,
                    plan=plan,
                    status=MasterAIStatus.WAITING_APPROVAL,
                    text=step_text,
                    error=None,
                    error_code="WAITING_APPROVAL",
                )

            self._cancel_remaining(
                orchestration_tasks
            )

            status = self._map_step_failure_status(
                step_status
            )

            self._record(
                request=request,
                event_type=MasterAIAuditEventType.TASK_FAILED,
                status=status,
                plan_id=plan.plan_id,
                task_id=task.task_id,
                provider_id=provider_id,
                error_code=step_status.value,
            )

            return self._final(
                request=request,
                plan=plan,
                status=status,
                text=None,
                error=(
                    step_error
                    or "Master AI step failed."
                ),
                error_code=step_status.value,
            )

        if not outputs:
            return self._final(
                request=request,
                plan=plan,
                status=MasterAIStatus.FAILED,
                text=None,
                error="Master AI produced no usable result.",
                error_code="EMPTY_RESULT",
            )

        return self._final(
            request=request,
            plan=plan,
            status=MasterAIStatus.COMPLETED,
            text=outputs[-1],
            error=None,
            error_code=None,
        )

    def cancel(
        self,
        request_id: str,
    ) -> tuple[str, ...]:
        if not request_id.strip():
            raise ValueError(
                "request_id must not be empty."
            )

        self._cancelled_requests.add(request_id)

        cancelled: list[str] = []

        for task_id in self._request_tasks.get(
            request_id,
            (),
        ):
            try:
                if self._task_tree.is_cancelled(
                    task_id
                ):
                    continue
            except KeyError:
                continue

            try:
                cancelled.extend(
                    self._task_tree.cancel(
                        task_id
                    )
                )
            except KeyError:
                continue

        return tuple(dict.fromkeys(cancelled))

    def _admit_plan(
        self,
        *,
        request: MasterAIRequest,
        plan: TaskPlan,
    ) -> tuple[OrchestrationTask, ...]:
        built_context = self._build_context(
            request
        )

        tasks: list[OrchestrationTask] = []
        by_id: dict[str, OrchestrationTask] = {}

        for planned in plan.tasks:
            parent = (
                by_id.get(planned.parent_task_id)
                if planned.parent_task_id is not None
                else None
            )

            depth = (
                0
                if parent is None
                else parent.depth + 1
            )

            messages: list[AIMessage] = []

            if built_context.text:
                messages.append(
                    AIMessage(
                        role="system",
                        content=(
                            "Relevant bounded ORVYN context:\n"
                            + built_context.text
                        ),
                    )
                )

            messages.append(
                AIMessage(
                    role="user",
                    content=request.text,
                )
            )

            task = OrchestrationTask(
                task_id=planned.task_id,
                request_id=request.request_id,
                role=planned.role,
                objective=planned.objective,
                input=tuple(messages),
                constraints=planned.routing_constraints,
                priority=TaskPriority.NORMAL,
                created_at=request.created_at,
                expires_at=request.expires_at,
                requested_capabilities=(
                    planned.requested_capabilities
                ),
                parent_task_id=planned.parent_task_id,
                depth=depth,
            )

            if parent is not None:
                delegation = DelegationRequest(
                    parent_task_id=parent.task_id,
                    child_task_id=task.task_id,
                    request_id=request.request_id,
                    role=task.role,
                    scope=task.requested_capabilities,
                    created_at=request.created_at,
                    expires_at=request.expires_at,
                    parent_permission=(
                        request.identity.permission_level
                    ),
                    requested_permission=(
                        request.identity.permission_level
                    ),
                    child_depth=depth,
                )

                self._task_tree.validate_delegation(
                    parent=parent,
                    delegation=delegation,
                )

            self._task_tree.register(task)

            tasks.append(task)
            by_id[task.task_id] = task

        return tuple(tasks)

    def _build_context(
        self,
        request: MasterAIRequest,
    ) -> BuiltContext:
        conversation_text = ""
        conversation_truncated = False

        if self._conversation_context is not None:
            conversation = (
                self._conversation_context.build(
                    request
                )
            )
            conversation_text = conversation.text
            conversation_truncated = (
                conversation.truncated
            )

        knowledge_context: tuple[TemporaryContext, ...] = ()
        knowledge_truncated = False

        if self._knowledge_context_builder is not None:
            knowledge = self._knowledge_context_builder.build(
                request_id=request.request_id,
                identity=request.identity,
                query=request.text,
            )
            knowledge_context = knowledge.temporary_context
            knowledge_truncated = knowledge.truncated

        if self._context_builder is None:
            local_parts = [
                conversation_text,
                *(
                    item.content
                    for item in knowledge_context
                ),
            ]

            return BuiltContext(
                text="\n".join(
                    part
                    for part in local_parts
                    if part
                ),
                memory_ids=(),
                truncated=(
                    conversation_truncated
                    or knowledge_truncated
                ),
            )

        if knowledge_context:
            persistent = self._context_builder.build(
                request_id=request.request_id,
                identity=request.identity,
                query=request.text,
                temporary_context=knowledge_context,
            )
        else:
            persistent = self._context_builder.build(
                request_id=request.request_id,
                identity=request.identity,
                query=request.text,
            )

        merged_parts = tuple(
            part
            for part in (
                conversation_text,
                persistent.text,
            )
            if part
        )

        return BuiltContext(
            text="\n".join(merged_parts),
            memory_ids=persistent.memory_ids,
            truncated=(
                conversation_truncated
                or knowledge_truncated
                or persistent.truncated
            ),
        )

    def _cancel_remaining(
        self,
        tasks: tuple[OrchestrationTask, ...],
    ) -> None:
        for task in tasks:
            self._cancel_task_if_possible(
                task.task_id
            )

    def _cancel_task_if_possible(
        self,
        task_id: str,
    ) -> None:
        try:
            self._task_tree.cancel(task_id)
        except KeyError:
            return

    @staticmethod
    def _map_step_failure_status(
        status: StepExecutionStatus,
    ) -> MasterAIStatus:
        if status is StepExecutionStatus.TIMEOUT:
            return MasterAIStatus.TIMEOUT

        if status is StepExecutionStatus.CANCELLED:
            return MasterAIStatus.CANCELLED

        if status is StepExecutionStatus.DENIED:
            return MasterAIStatus.REJECTED

        return MasterAIStatus.FAILED

    @staticmethod
    def _map_failure_status(
        status: OrchestrationStatus,
    ) -> MasterAIStatus:
        if status is OrchestrationStatus.TIMEOUT:
            return MasterAIStatus.TIMEOUT

        if status is OrchestrationStatus.CANCELLED:
            return MasterAIStatus.CANCELLED

        if status is OrchestrationStatus.REJECTED:
            return MasterAIStatus.REJECTED

        return MasterAIStatus.FAILED

    def _final(
        self,
        *,
        request: MasterAIRequest,
        plan: TaskPlan | None,
        status: MasterAIStatus,
        text: str | None,
        error: str | None,
        error_code: str | None,
    ) -> MasterAIResult:
        completed_at = self._clock()

        result = MasterAIResult(
            request_id=request.request_id,
            plan_id=(
                None
                if plan is None
                else plan.plan_id
            ),
            status=status,
            text=text,
            created_at=request.created_at,
            completed_at=completed_at,
            delegated_task_ids=(
                ()
                if plan is None
                else tuple(
                    task.task_id
                    for task in plan.tasks
                )
            ),
            error=error,
        )

        try:
            self._result_validator.validate(
                request=request,
                plan=plan,
                result=result,
            )
        except MasterAIResultValidationError as exc:
            validation_status = (
                MasterAIStatus.TIMEOUT
                if exc.code
                is MasterAIResultValidationCode.TASK_EXPIRED
                else MasterAIStatus.FAILED
            )

            result = MasterAIResult(
                request_id=request.request_id,
                plan_id=(
                    None
                    if plan is None
                    else plan.plan_id
                ),
                status=validation_status,
                text=None,
                created_at=request.created_at,
                completed_at=completed_at,
                delegated_task_ids=(
                    ()
                    if plan is None
                    else tuple(
                        task.task_id
                        for task in plan.tasks
                    )
                ),
                error="Master AI result validation failed.",
            )

            error_code = exc.code.value

        event_type = {
            MasterAIStatus.COMPLETED: (
                MasterAIAuditEventType.COMPLETED
            ),
            MasterAIStatus.CANCELLED: (
                MasterAIAuditEventType.CANCELLED
            ),
            MasterAIStatus.WAITING_APPROVAL: (
                MasterAIAuditEventType.WAITING_APPROVAL
            ),
        }.get(
            result.status,
            MasterAIAuditEventType.REJECTED
            if result.status is MasterAIStatus.REJECTED
            else MasterAIAuditEventType.TASK_FAILED,
        )

        self._record(
            request=request,
            event_type=event_type,
            status=result.status,
            plan_id=result.plan_id,
            error_code=error_code,
        )

        if (
            self._conversation_context is not None
            and result.status
            in {
                MasterAIStatus.COMPLETED,
                MasterAIStatus.WAITING_APPROVAL,
            }
            and result.text is not None
        ):
            self._conversation_context.record_exchange(
                request=request,
                response_text=result.text,
                timestamp=completed_at,
            )

        return result

    def _record(
        self,
        *,
        request: MasterAIRequest,
        event_type: MasterAIAuditEventType,
        status: MasterAIStatus,
        plan_id: str | None = None,
        task_id: str | None = None,
        provider_id: str | None = None,
        error_code: str | None = None,
    ) -> None:
        try:
            self._audit.record(
                MasterAIAuditEvent(
                    timestamp=self._clock(),
                    event_type=event_type,
                    request_id=request.request_id,
                    controller_id=request.controller_id,
                    mode=request.mode,
                    status=status,
                    plan_id=plan_id,
                    task_id=task_id,
                    provider_id=provider_id,
                    error_code=error_code,
                )
            )
        except Exception as exc:
            raise MasterAIAuditError(
                "Master AI audit failed closed."
            ) from exc
