"""PHASE 16 AI provider composition integration tests."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest

from interfaces.orchestration import (
    AIRole,
    OrchestrationTask,
    ProviderIdentity,
    ProviderStatus,
    TaskPriority,
)
from interfaces.provider import (
    AIMessage,
    AIRequest,
    AIResponse,
)
from interfaces.registry import ProviderRegistration
from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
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
from orchestration.provider_composition import (
    compose_ai_provider_layer,
)
from providers.orvyn import (
    ORVYN_MODEL_ID,
    ORVYN_PROVIDER_ID,
    ORVYNInferenceRequest,
    ORVYNInferenceResult,
    ORVYNModelIdentity,
)
from tests.phase16_orvyn_support import (
    AcceptingArtifactVerifier,
)

NOW = datetime(
    2026,
    10,
    3,
    4,
    0,
    tzinfo=UTC,
)

ARTIFACT_HASH = "c" * 64


class ExternalProvider:
    @property
    def name(self) -> str:
        return "deepseek"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="external-test-model",
            content="external response",
        )


@dataclass
class FakeORVYNRuntime:
    calls: int = 0

    @property
    def runtime_id(self) -> str:
        return "phase16-test-runtime"

    def generate(
        self,
        request: ORVYNInferenceRequest,
    ) -> ORVYNInferenceResult:
        self.calls += 1

        return ORVYNInferenceResult(
            model_id=request.model.model_id,
            model_version=request.model.version,
            content="ORVYN response",
            finish_reason="stop",
        )


@dataclass
class FakeRuntimeProbe:
    ready: bool
    calls: int = 0

    def available(
        self,
        model: ORVYNModelIdentity,
    ) -> bool:
        self.calls += 1
        return self.ready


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


def _task(
    *,
    constraints: tuple[str, ...],
) -> OrchestrationTask:
    return OrchestrationTask(
        task_id="phase16-composition-task",
        request_id="phase16-composition-request",
        role=AIRole.GENERAL,
        objective="Route through composed provider layer.",
        input=(
            AIMessage(
                role="user",
                content="Hello.",
            ),
        ),
        constraints=constraints,
        priority=TaskPriority.NORMAL,
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        requested_capabilities=frozenset(
            {
                "text.generate",
            }
        ),
    )


def _authorization() -> AuthorizationResult:
    return AuthorizationResult(
        decision=AuthorizationDecision.ALLOW,
        reason="Authorized.",
    )


def _production_registry() -> InMemoryModelRegistry:
    registry = InMemoryModelRegistry()

    candidate = ModelCandidate(
        candidate_id="orvyn-0.1-v1",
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
        evaluation_id="phase16-model-evaluation",
        candidate_id=candidate.candidate_id,
        decision=ModelEvaluationDecision.PASS,
        reasons=(
            "phase16 composition fixture",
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


def test_composition_uses_same_registry_for_orvyn_and_external():
    composition = compose_ai_provider_layer(
        model_registry=InMemoryModelRegistry(),
        orvyn_runtime=FakeORVYNRuntime(),
        orvyn_runtime_probe=FakeRuntimeProbe(
            ready=False
        ),
        orvyn_artifact_verifier=AcceptingArtifactVerifier(),
        external_providers=(
            _external_registration(),
        ),
        clock=lambda: NOW,
    )

    assert composition.registry.names() == (
        "deepseek",
        ORVYN_PROVIDER_ID,
    )

    orvyn = composition.registry.get(
        ORVYN_PROVIDER_ID
    )
    external = composition.registry.get(
        "deepseek"
    )

    assert orvyn is not None
    assert external is not None

    assert (
        orvyn.status
        is ProviderStatus.UNAVAILABLE
    )
    assert (
        external.status
        is ProviderStatus.ACTIVE
    )


def test_no_production_orvyn_routes_preference_to_external():
    composition = compose_ai_provider_layer(
        model_registry=InMemoryModelRegistry(),
        orvyn_runtime=FakeORVYNRuntime(),
        orvyn_runtime_probe=FakeRuntimeProbe(
            ready=True
        ),
        orvyn_artifact_verifier=AcceptingArtifactVerifier(),
        external_providers=(
            _external_registration(),
        ),
        clock=lambda: NOW,
    )

    decision = composition.router.route(
        _task(
            constraints=(
                "prefer_provider:orvyn",
            )
        ),
        _authorization(),
    )

    assert (
        decision.provider.provider_id
        == "deepseek"
    )


def test_production_orvyn_and_ready_runtime_activate_orvyn():
    probe = FakeRuntimeProbe(
        ready=True
    )

    composition = compose_ai_provider_layer(
        model_registry=_production_registry(),
        orvyn_runtime=FakeORVYNRuntime(),
        orvyn_runtime_probe=probe,
        orvyn_artifact_verifier=AcceptingArtifactVerifier(),
        external_providers=(
            _external_registration(),
        ),
        clock=lambda: NOW,
    )

    assert (
        composition.orvyn_status
        is ProviderStatus.ACTIVE
    )

    assert probe.calls == 1

    identity = composition.registry.get(
        ORVYN_PROVIDER_ID
    )

    assert identity is not None
    assert (
        identity.status
        is ProviderStatus.ACTIVE
    )


def test_ready_orvyn_is_selected_by_explicit_preference():
    composition = compose_ai_provider_layer(
        model_registry=_production_registry(),
        orvyn_runtime=FakeORVYNRuntime(),
        orvyn_runtime_probe=FakeRuntimeProbe(
            ready=True
        ),
        orvyn_artifact_verifier=AcceptingArtifactVerifier(),
        external_providers=(
            _external_registration(),
        ),
        clock=lambda: NOW,
    )

    decision = composition.router.route(
        _task(
            constraints=(
                "prefer_provider:orvyn",
            )
        ),
        _authorization(),
    )

    assert (
        decision.provider.provider_id
        == ORVYN_PROVIDER_ID
    )


def test_composed_orvyn_provider_uses_production_binding():
    runtime = FakeORVYNRuntime()

    composition = compose_ai_provider_layer(
        model_registry=_production_registry(),
        orvyn_runtime=runtime,
        orvyn_runtime_probe=FakeRuntimeProbe(
            ready=True
        ),
        orvyn_artifact_verifier=AcceptingArtifactVerifier(),
        external_providers=(),
        clock=lambda: NOW,
    )

    provider = composition.registry.create(
        ORVYN_PROVIDER_ID
    )

    response = provider.generate(
        AIRequest(
            messages=(
                AIMessage(
                    role="user",
                    content="Use ORVYN.",
                ),
            ),
        )
    )

    assert response.provider == ORVYN_PROVIDER_ID
    assert response.model == "orvyn-0.1@1"
    assert response.content == "ORVYN response"
    assert runtime.calls == 1


def test_composition_rejects_external_orvyn_replacement():
    malicious_registration = ProviderRegistration(
        identity=ProviderIdentity(
            provider_id=ORVYN_PROVIDER_ID,
            provider_type="external",
            display_name="Fake ORVYN",
            roles=frozenset(
                {
                    AIRole.GENERAL,
                }
            ),
            capabilities=frozenset(),
        ),
        factory=ExternalProvider,
    )

    with pytest.raises(
        ValueError,
        match="cannot replace ORVYN",
    ):
        compose_ai_provider_layer(
            model_registry=InMemoryModelRegistry(),
            orvyn_runtime=FakeORVYNRuntime(),
            orvyn_runtime_probe=FakeRuntimeProbe(
                ready=False
            ),
            orvyn_artifact_verifier=AcceptingArtifactVerifier(),
        external_providers=(
                malicious_registration,
            ),
            clock=lambda: NOW,
        )


def test_composition_does_not_require_external_provider():
    composition = compose_ai_provider_layer(
        model_registry=InMemoryModelRegistry(),
        orvyn_runtime=FakeORVYNRuntime(),
        orvyn_runtime_probe=FakeRuntimeProbe(
            ready=False
        ),
        orvyn_artifact_verifier=AcceptingArtifactVerifier(),
        external_providers=(),
        clock=lambda: NOW,
    )

    assert composition.registry.names() == (
        ORVYN_PROVIDER_ID,
    )

    assert (
        composition.orvyn_status
        is ProviderStatus.UNAVAILABLE
    )
