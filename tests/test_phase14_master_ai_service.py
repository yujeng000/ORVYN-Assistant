"""PHASE 14 Master AI planner/coordinator tests."""

from datetime import UTC, datetime, timedelta

from interfaces.master_ai import (
    MasterAIMode,
    MasterAIRequest,
    MasterAIStatus,
)
from interfaces.orchestration import (
    AIRole,
    OrchestrationLimits,
    OrchestrationResult,
    OrchestrationStatus,
)
from interfaces.security import (
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from master_ai.audit import (
    InMemoryMasterAIAuditSink,
    MasterAIAuditEventType,
)
from master_ai.planner import DefaultTaskPlanner
from master_ai.service import MasterAIService
from memory.context import BuiltContext
from orchestration.task_control import TaskTreeController

NOW = datetime(2026, 10, 2, 17, 0, tzinfo=UTC)


class SequenceIds:
    def __init__(self) -> None:
        self._value = 0

    def __call__(self) -> str:
        self._value += 1
        return f"id-{self._value}"


class SuccessfulOrchestrator:
    def __init__(self) -> None:
        self.tasks = []

    def execute(
        self,
        task,
        *,
        caller,
        approval_id=None,
    ):
        self.tasks.append(task)

        return OrchestrationResult(
            task_id=task.task_id,
            provider_id=(
                "coding-provider"
                if task.role is AIRole.CODING
                else "general-provider"
            ),
            role=task.role,
            status=OrchestrationStatus.COMPLETED,
            output=f"answer:{task.role.value}",
            error=None,
            created_at=NOW + timedelta(seconds=1),
            completed_at=NOW + timedelta(seconds=2),
        )


class TimeoutOrchestrator:
    def execute(
        self,
        task,
        *,
        caller,
        approval_id=None,
    ):
        return OrchestrationResult(
            task_id=task.task_id,
            provider_id="provider",
            role=task.role,
            status=OrchestrationStatus.TIMEOUT,
            output=None,
            error="timeout",
            created_at=NOW + timedelta(seconds=1),
            completed_at=NOW + timedelta(seconds=2),
        )


class StaticContextBuilder:
    def build(
        self,
        *,
        request_id,
        identity,
        query,
        temporary_context=(),
    ):
        return BuiltContext(
            text="bounded remembered project context",
            memory_ids=("memory-1",),
            truncated=False,
        )


def _identity() -> RequestIdentity:
    return RequestIdentity(
        principal_id="controller-1",
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.BASIC,
    )


def _request(
    *,
    text: str = "Answer this question.",
    mode: MasterAIMode = MasterAIMode.SINGLE_AI,
    expires_at=None,
) -> MasterAIRequest:
    return MasterAIRequest(
        request_id="request-1",
        conversation_id="conversation-1",
        controller_id="controller-1",
        identity=_identity(),
        text=text,
        created_at=NOW,
        expires_at=(
            expires_at
            or NOW + timedelta(seconds=30)
        ),
        mode=mode,
    )


def _service(
    orchestrator,
    *,
    context_builder=None,
    clock=None,
):
    ids = SequenceIds()
    planner = DefaultTaskPlanner(
        clock=lambda: NOW,
        id_factory=ids,
    )
    audit = InMemoryMasterAIAuditSink()

    service = MasterAIService(
        planner=planner,
        orchestrator=orchestrator,
        task_tree=TaskTreeController(
            OrchestrationLimits(
                max_concurrent_tasks=4,
                max_task_depth=2,
                max_child_tasks=4,
                task_timeout_seconds=60,
            ),
            clock=lambda: NOW,
        ),
        audit=audit,
        context_builder=context_builder,
        clock=clock or (lambda: NOW + timedelta(seconds=3)),
    )

    return service, audit


def test_single_ai_mode_executes_one_general_task() -> None:
    orchestrator = SuccessfulOrchestrator()
    service, audit = _service(orchestrator)

    result = service.execute(_request())

    assert result.status is MasterAIStatus.COMPLETED
    assert result.text == "answer:general"
    assert len(orchestrator.tasks) == 1
    assert orchestrator.tasks[0].role is AIRole.GENERAL

    assert audit.events()[0].event_type is (
        MasterAIAuditEventType.RECEIVED
    )


def test_multi_ai_mode_delegates_specialist() -> None:
    orchestrator = SuccessfulOrchestrator()
    service, _ = _service(orchestrator)

    result = service.execute(
        _request(
            text="Please debug this Python code.",
            mode=MasterAIMode.MULTI_AI,
        )
    )

    assert result.status is MasterAIStatus.COMPLETED
    assert len(orchestrator.tasks) == 2
    assert orchestrator.tasks[0].role is AIRole.GENERAL
    assert orchestrator.tasks[1].role is AIRole.CODING

    assert (
        orchestrator.tasks[1].parent_task_id
        == orchestrator.tasks[0].task_id
    )
    assert orchestrator.tasks[1].depth == 1


def test_memory_context_is_bounded_into_provider_input() -> None:
    orchestrator = SuccessfulOrchestrator()
    service, _ = _service(
        orchestrator,
        context_builder=StaticContextBuilder(),
    )

    result = service.execute(_request())

    assert result.status is MasterAIStatus.COMPLETED

    messages = orchestrator.tasks[0].input

    assert len(messages) == 2
    assert messages[0].role == "system"
    assert "bounded remembered project context" in (
        messages[0].content
    )


def test_orchestrator_timeout_maps_to_master_timeout() -> None:
    service, _ = _service(
        TimeoutOrchestrator()
    )

    result = service.execute(_request())

    assert result.status is MasterAIStatus.TIMEOUT
    assert result.text is None


def test_expired_request_never_reaches_orchestrator() -> None:
    orchestrator = SuccessfulOrchestrator()

    service, _ = _service(
        orchestrator,
        clock=lambda: NOW + timedelta(seconds=31),
    )

    result = service.execute(
        _request(
            expires_at=NOW + timedelta(seconds=30),
        )
    )

    assert result.status is MasterAIStatus.TIMEOUT
    assert orchestrator.tasks == []


def test_pre_cancelled_request_never_executes() -> None:
    orchestrator = SuccessfulOrchestrator()
    service, _ = _service(orchestrator)

    service.cancel("request-1")

    result = service.execute(_request())

    assert result.status is MasterAIStatus.CANCELLED
    assert orchestrator.tasks == []


def test_multi_ai_unknown_domain_does_not_force_fake_specialist() -> None:
    orchestrator = SuccessfulOrchestrator()
    service, _ = _service(orchestrator)

    result = service.execute(
        _request(
            text="Hello there.",
            mode=MasterAIMode.MULTI_AI,
        )
    )

    assert result.status is MasterAIStatus.COMPLETED
    assert len(orchestrator.tasks) == 1


def test_audit_never_contains_user_prompt() -> None:
    orchestrator = SuccessfulOrchestrator()
    service, audit = _service(orchestrator)

    secret_prompt = "private user conversation text"

    result = service.execute(
        _request(text=secret_prompt)
    )

    assert result.status is MasterAIStatus.COMPLETED
    assert secret_prompt not in repr(audit.events())
