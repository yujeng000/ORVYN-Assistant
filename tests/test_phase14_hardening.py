"""PHASE 14 hardening and isolation tests."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from interfaces.master_ai import (
    MasterAIMode,
    MasterAIRequest,
    MasterAIResult,
    MasterAIStatus,
)
from interfaces.orchestration import (
    OrchestrationLimits,
    OrchestrationResult,
    OrchestrationStatus,
)
from interfaces.security import (
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from master_ai.audit import InMemoryMasterAIAuditSink
from master_ai.conversation import ConversationContextStore
from master_ai.planner import DefaultTaskPlanner
from master_ai.service import MasterAIService
from master_ai.validation import (
    MasterAIResultValidationCode,
    MasterAIResultValidationError,
    StrictMasterAIResultValidator,
)
from orchestration.task_control import TaskTreeController

NOW = datetime(2026, 10, 2, 22, 0, tzinfo=UTC)


class Ids:
    def __init__(self):
        self.value = 0

    def __call__(self):
        self.value += 1
        return f"id-{self.value}"


class RecordingOrchestrator:
    def __init__(
        self,
        *,
        output="safe response",
    ):
        self.output = output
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
            provider_id="provider-1",
            role=task.role,
            status=OrchestrationStatus.COMPLETED,
            output=self.output,
            error=None,
            created_at=NOW,
            completed_at=NOW,
        )


def _identity(
    controller_id="controller-1",
):
    return RequestIdentity(
        principal_id=controller_id,
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.BASIC,
    )


def _request(
    *,
    request_id="request-1",
    controller_id="controller-1",
    session_id="session-1",
    source_channel="whatsapp",
    text="hello",
):
    return MasterAIRequest(
        request_id=request_id,
        conversation_id="conversation-1",
        controller_id=controller_id,
        identity=_identity(controller_id),
        text=text,
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=1),
        mode=MasterAIMode.SINGLE_AI,
        session_id=session_id,
        source_channel=source_channel,
    )


def _service(
    orchestrator,
    *,
    conversation=None,
    clock=lambda: NOW,
):
    return MasterAIService(
        planner=DefaultTaskPlanner(
            clock=lambda: NOW,
            id_factory=Ids(),
        ),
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
        audit=InMemoryMasterAIAuditSink(),
        conversation_context=conversation,
        clock=clock,
    )


def test_secret_input_never_reaches_planner_provider():
    orchestrator = RecordingOrchestrator()
    service = _service(orchestrator)

    result = service.execute(
        _request(
            text="api_key=DO_NOT_SEND_TO_AI"
        )
    )

    assert result.status is MasterAIStatus.REJECTED
    assert result.text is None
    assert orchestrator.tasks == []


def test_secret_provider_output_is_not_released():
    orchestrator = RecordingOrchestrator(
        output="token=DO_NOT_RELEASE"
    )

    service = _service(orchestrator)

    result = service.execute(
        _request()
    )

    assert result.status is MasterAIStatus.FAILED
    assert result.text is None


def test_conversation_context_is_session_scoped():
    store = ConversationContextStore(
        max_turns=6,
        max_chars=1000,
    )

    orchestrator = RecordingOrchestrator(
        output="first answer"
    )

    service = _service(
        orchestrator,
        conversation=store,
    )

    first = service.execute(
        _request(
            request_id="request-1",
            text="first question",
        )
    )

    assert first.status is MasterAIStatus.COMPLETED

    orchestrator.output = "second answer"

    second = service.execute(
        _request(
            request_id="request-2",
            text="second question",
        )
    )

    assert second.status is MasterAIStatus.COMPLETED

    second_task = orchestrator.tasks[-1]

    assert len(second_task.input) == 2
    assert second_task.input[0].role == "system"
    assert "first question" in second_task.input[0].content
    assert "first answer" in second_task.input[0].content


def test_conversation_context_does_not_cross_session():
    store = ConversationContextStore(
        max_turns=6,
        max_chars=1000,
    )

    orchestrator = RecordingOrchestrator()

    service = _service(
        orchestrator,
        conversation=store,
    )

    service.execute(
        _request(
            request_id="request-1",
            session_id="session-A",
            text="session A data",
        )
    )

    service.execute(
        _request(
            request_id="request-2",
            session_id="session-B",
            text="session B question",
        )
    )

    task = orchestrator.tasks[-1]

    assert len(task.input) == 1
    assert "session A data" not in task.input[0].content


def test_conversation_context_does_not_cross_controller():
    store = ConversationContextStore(
        max_turns=6,
        max_chars=1000,
    )

    orchestrator = RecordingOrchestrator()

    service = _service(
        orchestrator,
        conversation=store,
    )

    service.execute(
        _request(
            request_id="request-1",
            controller_id="controller-1",
            text="controller one private context",
        )
    )

    service.execute(
        _request(
            request_id="request-2",
            controller_id="controller-2",
            text="controller two question",
        )
    )

    task = orchestrator.tasks[-1]

    assert len(task.input) == 1
    assert (
        "controller one private context"
        not in task.input[0].content
    )


def test_completed_result_after_expiration_is_rejected():
    request = _request()

    result = MasterAIResult(
        request_id=request.request_id,
        plan_id=None,
        status=MasterAIStatus.COMPLETED,
        text="late answer",
        created_at=request.created_at,
        completed_at=request.expires_at,
    )

    validator = StrictMasterAIResultValidator()

    try:
        validator.validate(
            request=request,
            plan=None,
            result=result,
        )
    except MasterAIResultValidationError as exc:
        assert (
            exc.code
            is MasterAIResultValidationCode.TASK_EXPIRED
        )
    else:
        raise AssertionError(
            "expired successful result was accepted"
        )


def test_master_ai_has_no_whatsapp_dependency():
    source = "\n".join(
        path.read_text()
        for path in sorted(
            Path("master_ai").glob("*.py")
        )
    )

    assert "channels.whatsapp" not in source
    assert "WhatsApp" not in source


def test_whatsapp_adapter_has_no_execution_authority():
    source = "\n".join(
        path.read_text()
        for path in sorted(
            Path("channels/whatsapp").glob("*.py")
        )
    )

    forbidden = (
        "subprocess",
        "os.system",
        "shell=True",
        "security.privilege.executor",
        "PrivilegeBroker",
        "AgentToolManager",
        "ToolManager",
        "docker.sock",
        "/var/run/docker",
        "sudo ",
    )

    for item in forbidden:
        assert item not in source
