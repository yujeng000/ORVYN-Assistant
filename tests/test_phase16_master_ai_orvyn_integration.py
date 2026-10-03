"""PHASE 16 Master AI -> Orchestrator -> ORVYN integration tests."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from interfaces.errors import AIProviderError
from interfaces.master_ai import (
    MasterAIMode,
    MasterAIRequest,
    MasterAIStatus,
    PlannedTask,
    PlanStepKind,
    TaskPlan,
)
from interfaces.orchestration import (
    AIRole,
    OrchestrationLimits,
    ProviderIdentity,
    ProviderStatus,
)
from interfaces.provider import (
    AIRequest,
    AIResponse,
)
from interfaces.registry import ProviderRegistration
from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
    SecurityRequest,
)
from knowledge.models.contracts import (
    ModelEvaluation,
    ModelEvaluationDecision,
)
from knowledge.models.registry import (
    InMemoryModelRegistry,
)
from knowledge.training.contracts import (
    ModelCandidate,
)
from master_ai.audit import (
    InMemoryMasterAIAuditSink,
)
from master_ai.execution import (
    MasterAIStepExecutor,
)
from master_ai.provider_preference import (
    PreferredProviderPlanner,
)
from master_ai.service import MasterAIService
from orchestration.audit import (
    InMemoryOrchestrationAuditSink,
    OrchestrationFailureCode,
)
from orchestration.orchestrator import (
    AIOrchestrator,
)
from orchestration.provider_composition import (
    compose_ai_provider_layer,
)
from orchestration.task_control import (
    TaskTreeController,
)
from orchestration.validation import (
    StrictResultValidator,
)
from policy.rules import AI_ORCHESTRATE
from providers.orvyn import (
    ORVYN_MODEL_ID,
    ORVYN_PROVIDER_ID,
    ORVYNInferenceRequest,
    ORVYNInferenceResult,
    ORVYNModelIdentity,
    ORVYNProviderError,
)
from tests.phase16_orvyn_support import (
    AcceptingArtifactVerifier,
)

NOW = datetime(
    2026,
    10,
    3,
    5,
    0,
    tzinfo=UTC,
)

ARTIFACT_HASH = "d" * 64


class StaticPlanner:
    def __init__(
        self,
        *,
        routing_constraints: tuple[str, ...] = (),
    ) -> None:
        self._routing_constraints = (
            routing_constraints
        )

    def plan(
        self,
        request: MasterAIRequest,
    ) -> TaskPlan:
        return TaskPlan(
            plan_id="phase16-plan",
            request_id=request.request_id,
            mode=request.mode,
            tasks=(
                PlannedTask(
                    task_id="phase16-ai-task",
                    role=AIRole.GENERAL,
                    objective="Answer through AI provider.",
                    kind=PlanStepKind.AI_TASK,
                    requested_capabilities=frozenset(
                        {
                            "text.generate",
                        }
                    ),
                    routing_constraints=(
                        self._routing_constraints
                    ),
                ),
            ),
            created_at=request.created_at,
            expires_at=request.expires_at,
        )


@dataclass
class TestORVYNRuntime:
    ready: bool = True
    fail: bool = False
    calls: int = 0

    @property
    def runtime_id(self) -> str:
        return "phase16-e2e-runtime"

    def available(
        self,
        model: ORVYNModelIdentity,
    ) -> bool:
        return self.ready

    def generate(
        self,
        request: ORVYNInferenceRequest,
    ) -> ORVYNInferenceResult:
        self.calls += 1

        if self.fail:
            raise RuntimeError(
                "simulated ORVYN runtime failure"
            )

        return ORVYNInferenceResult(
            model_id=request.model.model_id,
            model_version=request.model.version,
            content="ORVYN E2E response",
            finish_reason="stop",
        )


class ExternalProvider:
    calls = 0

    @property
    def name(self) -> str:
        return "deepseek"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        type(self).calls += 1

        return AIResponse(
            provider=self.name,
            model="external-test-model",
            content="External E2E response",
            finish_reason="stop",
        )


class RecordingAuthorizer:
    def __init__(
        self,
        *,
        allowed: bool = True,
    ) -> None:
        self.allowed = allowed
        self.requests: list[
            SecurityRequest
        ] = []

    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        self.requests.append(
            request
        )

        return AuthorizationResult(
            decision=(
                AuthorizationDecision.ALLOW
                if self.allowed
                else AuthorizationDecision.DENY
            ),
            reason=(
                "Allowed."
                if self.allowed
                else "Denied."
            ),
        )


def _identity() -> RequestIdentity:
    return RequestIdentity(
        principal_id="controller-phase16",
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.BASIC,
    )


def _request() -> MasterAIRequest:
    return MasterAIRequest(
        request_id="phase16-master-request",
        conversation_id="phase16-conversation",
        controller_id="controller-phase16",
        identity=_identity(),
        text="Answer using the preferred AI provider.",
        created_at=NOW,
        expires_at=NOW + timedelta(seconds=30),
        mode=MasterAIMode.SINGLE_AI,
    )


def _external_registration() -> ProviderRegistration:
    return ProviderRegistration(
        identity=ProviderIdentity(
            provider_id="deepseek",
            provider_type="external_test",
            display_name="DeepSeek Test",
            roles=frozenset(
                {
                    AIRole.GENERAL,
                }
            ),
            capabilities=frozenset(
                {
                    "text.generate",
                }
            ),
            status=ProviderStatus.ACTIVE,
        ),
        factory=ExternalProvider,
    )


def _production_registry() -> InMemoryModelRegistry:
    registry = InMemoryModelRegistry()

    candidate = ModelCandidate(
        candidate_id="phase16-orvyn-candidate",
        model_id=ORVYN_MODEL_ID,
        version=1,
        base_model_reference="foundation:temporary-base",
        artifact_reference="artifact://orvyn-0.1/v1",
        artifact_hash=ARTIFACT_HASH,
        dataset_id="phase16-dataset",
        dataset_version=1,
        training_job_id="phase16-training-job",
        created_at=NOW,
    )

    registry.register(
        candidate
    )

    evaluation = ModelEvaluation(
        evaluation_id="phase16-evaluation",
        candidate_id=candidate.candidate_id,
        decision=ModelEvaluationDecision.PASS,
        reasons=(
            "phase16 integration fixture",
        ),
        timestamp=NOW,
    )

    registry.record_evaluation(
        model_id=ORVYN_MODEL_ID,
        version=1,
        evaluation=evaluation,
        now=NOW,
    )

    registry.approve(
        model_id=ORVYN_MODEL_ID,
        version=1,
        approval_reference="phase16-test-approval",
        now=NOW,
    )

    registry.promote(
        promotion_id="phase16-test-promotion",
        model_id=ORVYN_MODEL_ID,
        version=1,
        approval_reference="phase16-test-promotion-approval",
        now=NOW,
    )

    return registry


def _empty_registry() -> InMemoryModelRegistry:
    return InMemoryModelRegistry()


def _build_service(
    *,
    model_registry: InMemoryModelRegistry,
    runtime: TestORVYNRuntime,
    authorizer: RecordingAuthorizer,
    routing_constraints: tuple[str, ...] = (),
):
    ExternalProvider.calls = 0

    composition = compose_ai_provider_layer(
        model_registry=model_registry,
        orvyn_runtime=runtime,
        orvyn_runtime_probe=runtime,
        orvyn_artifact_verifier=AcceptingArtifactVerifier(),
        external_providers=(
            _external_registration(),
        ),
        clock=lambda: NOW + timedelta(seconds=1),
    )

    orchestration_audit = (
        InMemoryOrchestrationAuditSink()
    )

    orchestrator = AIOrchestrator(
        registry=composition.registry,
        router=composition.router,
        authorizer=authorizer,
        result_validator=StrictResultValidator(
            clock=lambda: NOW + timedelta(seconds=2),
        ),
        audit_sink=orchestration_audit,
        clock=lambda: NOW + timedelta(seconds=2),
    )

    base_planner = StaticPlanner(
        routing_constraints=routing_constraints
    )

    planner = PreferredProviderPlanner(
        base_planner,
        provider_id=ORVYN_PROVIDER_ID,
    )

    master_audit = InMemoryMasterAIAuditSink()

    step_executor = MasterAIStepExecutor(
        orchestrator=orchestrator,
        clock=lambda: NOW + timedelta(seconds=2),
    )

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
        audit=master_audit,
        step_executor=step_executor,
        clock=lambda: NOW + timedelta(seconds=3),
    )

    return (
        service,
        composition,
        orchestration_audit,
        master_audit,
    )


def test_orvyn_provider_error_uses_existing_provider_error_boundary():
    assert issubclass(
        ORVYNProviderError,
        AIProviderError,
    )


def test_preference_planner_adds_soft_orvyn_routing_constraint():
    planner = PreferredProviderPlanner(
        StaticPlanner(),
        provider_id=ORVYN_PROVIDER_ID,
    )

    plan = planner.plan(
        _request()
    )

    assert (
        plan.tasks[0].routing_constraints
        == ("prefer_provider:orvyn",)
    )


def test_preference_planner_preserves_explicit_provider_pin():
    planner = PreferredProviderPlanner(
        StaticPlanner(
            routing_constraints=(
                "provider:deepseek",
            )
        ),
        provider_id=ORVYN_PROVIDER_ID,
    )

    plan = planner.plan(
        _request()
    )

    assert (
        plan.tasks[0].routing_constraints
        == ("provider:deepseek",)
    )


def test_master_ai_reaches_ready_orvyn_through_existing_orchestrator():
    runtime = TestORVYNRuntime(
        ready=True
    )

    authorizer = RecordingAuthorizer()

    (
        service,
        composition,
        orchestration_audit,
        master_audit,
    ) = _build_service(
        model_registry=_production_registry(),
        runtime=runtime,
        authorizer=authorizer,
    )

    result = service.execute(
        _request()
    )

    assert result.status is MasterAIStatus.COMPLETED
    assert result.text == "ORVYN E2E response"

    assert runtime.calls == 1
    assert ExternalProvider.calls == 0

    assert (
        composition.orvyn_status
        is ProviderStatus.ACTIVE
    )

    assert len(authorizer.requests) == 1
    assert (
        authorizer.requests[0].action_name
        == AI_ORCHESTRATE
    )

    assert len(
        orchestration_audit.events
    ) == 1

    assert (
        orchestration_audit.events[0].provider_id
        == ORVYN_PROVIDER_ID
    )

    assert (
        "ORVYN E2E response"
        not in repr(
            orchestration_audit.events[0]
        )
    )

    assert (
        "ORVYN E2E response"
        not in repr(
            master_audit.events()
        )
    )


def test_master_ai_uses_external_at_routing_when_orvyn_unavailable():
    runtime = TestORVYNRuntime(
        ready=True
    )

    (
        service,
        composition,
        _,
        _,
    ) = _build_service(
        model_registry=_empty_registry(),
        runtime=runtime,
        authorizer=RecordingAuthorizer(),
    )

    result = service.execute(
        _request()
    )

    assert (
        composition.orvyn_status
        is ProviderStatus.UNAVAILABLE
    )

    assert result.status is MasterAIStatus.COMPLETED
    assert result.text == "External E2E response"

    assert runtime.calls == 0
    assert ExternalProvider.calls == 1


def test_selected_orvyn_runtime_failure_does_not_execute_external():
    runtime = TestORVYNRuntime(
        ready=True,
        fail=True,
    )

    (
        service,
        _,
        orchestration_audit,
        _,
    ) = _build_service(
        model_registry=_production_registry(),
        runtime=runtime,
        authorizer=RecordingAuthorizer(),
    )

    result = service.execute(
        _request()
    )

    assert result.status is MasterAIStatus.FAILED
    assert runtime.calls == 1

    assert ExternalProvider.calls == 0

    assert len(
        orchestration_audit.events
    ) == 1

    assert (
        orchestration_audit.events[0].provider_id
        == ORVYN_PROVIDER_ID
    )

    assert (
        orchestration_audit.events[0].failure_code
        is OrchestrationFailureCode.PROVIDER_ERROR
    )


def test_security_denial_prevents_orvyn_and_external_execution():
    runtime = TestORVYNRuntime(
        ready=True
    )

    authorizer = RecordingAuthorizer(
        allowed=False
    )

    (
        service,
        _,
        orchestration_audit,
        _,
    ) = _build_service(
        model_registry=_production_registry(),
        runtime=runtime,
        authorizer=authorizer,
    )

    result = service.execute(
        _request()
    )

    assert result.status is MasterAIStatus.REJECTED

    assert runtime.calls == 0
    assert ExternalProvider.calls == 0

    assert len(authorizer.requests) == 1
    assert (
        authorizer.requests[0].action_name
        == AI_ORCHESTRATE
    )

    assert (
        orchestration_audit.events[0].failure_code
        is OrchestrationFailureCode.POLICY_DENIED
    )
