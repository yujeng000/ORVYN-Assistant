"""PHASE 16 ORVYN-0.1 provider foundation tests."""

from dataclasses import dataclass

import pytest

from interfaces.orchestration import (
    AIRole,
    ProviderStatus,
)
from interfaces.provider import (
    AIMessage,
    AIRequest,
)
from interfaces.registry import ProviderRegistry
from knowledge.models.contracts import (
    ModelEvaluationDecision,
    ModelRecord,
    ModelRegistryState,
)
from knowledge.training.contracts import ModelCandidate
from providers.orvyn import (
    ORVYN_MODEL_ID,
    ORVYN_PROVIDER_ID,
    ORVYNInferenceRequest,
    ORVYNInferenceResult,
    ORVYNModelIdentity,
    ORVYNProvider,
    ORVYNProviderError,
    ProductionORVYNModelResolver,
    orvyn_provider_identity,
    register_orvyn_provider,
)
from tests.test_phase15_evaluation_approval import NOW

_ARTIFACT_HASH = "a" * 64


def _candidate() -> ModelCandidate:
    return ModelCandidate(
        candidate_id="orvyn-0.1-candidate-v1",
        model_id=ORVYN_MODEL_ID,
        version=1,
        base_model_reference="foundation:temporary-base",
        artifact_reference="artifact://orvyn-0.1/v1",
        artifact_hash=_ARTIFACT_HASH,
        dataset_id="orvyn-dataset",
        dataset_version=1,
        training_job_id="training-orvyn-v1",
        created_at=NOW,
    )


def _production_record() -> ModelRecord:
    return ModelRecord(
        candidate=_candidate(),
        state=ModelRegistryState.PRODUCTION,
        updated_at=NOW,
        evaluation_reference="evaluation-orvyn-v1",
        evaluation_decision=ModelEvaluationDecision.PASS,
        approval_reference="approval-orvyn-v1",
    )


class EmptyRegistry:
    def production(
        self,
        model_id: str,
    ) -> ModelRecord | None:
        return None


class ProductionRegistry:
    def production(
        self,
        model_id: str,
    ) -> ModelRecord | None:
        if model_id != ORVYN_MODEL_ID:
            return None

        return _production_record()


@dataclass
class CapturingRuntime:
    seen: ORVYNInferenceRequest | None = None

    @property
    def runtime_id(self) -> str:
        return "test-runtime"

    def generate(
        self,
        request: ORVYNInferenceRequest,
    ) -> ORVYNInferenceResult:
        self.seen = request

        return ORVYNInferenceResult(
            model_id=request.model.model_id,
            model_version=request.model.version,
            content="ORVYN test runtime response.",
            finish_reason="stop",
        )


class MismatchedRuntime:
    @property
    def runtime_id(self) -> str:
        return "mismatch-runtime"

    def generate(
        self,
        request: ORVYNInferenceRequest,
    ) -> ORVYNInferenceResult:
        return ORVYNInferenceResult(
            model_id=request.model.model_id,
            model_version=request.model.version + 1,
            content="mismatched",
        )


def test_model_identity_requires_official_orvyn_model():
    with pytest.raises(ValueError):
        ORVYNModelIdentity(
            model_id="other-model",
            version=1,
            artifact_reference="artifact://other",
            artifact_hash=_ARTIFACT_HASH,
            base_model_reference="base:model",
        )


def test_resolver_returns_none_without_production_model():
    resolver = ProductionORVYNModelResolver(
        EmptyRegistry()
    )

    assert resolver.resolve() is None


def test_resolver_maps_existing_phase15_production_record():
    resolver = ProductionORVYNModelResolver(
        ProductionRegistry()
    )

    resolved = resolver.resolve()

    assert resolved is not None
    assert resolved.model_id == ORVYN_MODEL_ID
    assert resolved.version == 1
    assert resolved.artifact_hash == _ARTIFACT_HASH


def test_provider_fails_closed_without_production_model():
    provider = ORVYNProvider(
        resolver=ProductionORVYNModelResolver(
            EmptyRegistry()
        ),
        runtime=CapturingRuntime(),
    )

    with pytest.raises(
        ORVYNProviderError,
        match="No verified production",
    ):
        provider.generate(
            AIRequest(
                messages=(
                    AIMessage(
                        role="user",
                        content="hello",
                    ),
                ),
            )
        )


def test_provider_maps_existing_ai_contract_to_runtime():
    runtime = CapturingRuntime()

    provider = ORVYNProvider(
        resolver=ProductionORVYNModelResolver(
            ProductionRegistry()
        ),
        runtime=runtime,
    )

    response = provider.generate(
        AIRequest(
            messages=(
                AIMessage(
                    role="system",
                    content="system context",
                ),
                AIMessage(
                    role="user",
                    content="hello ORVYN",
                ),
            ),
            model=ORVYN_MODEL_ID,
            max_output_tokens=128,
        )
    )

    assert provider.name == ORVYN_PROVIDER_ID
    assert response.provider == ORVYN_PROVIDER_ID
    assert response.model == "orvyn-0.1@1"
    assert response.content == "ORVYN test runtime response."

    assert runtime.seen is not None
    assert runtime.seen.model.model_id == ORVYN_MODEL_ID
    assert runtime.seen.max_output_tokens == 128


def test_provider_rejects_runtime_model_identity_mismatch():
    provider = ORVYNProvider(
        resolver=ProductionORVYNModelResolver(
            ProductionRegistry()
        ),
        runtime=MismatchedRuntime(),
    )

    with pytest.raises(
        ORVYNProviderError,
        match="does not match bound production model",
    ):
        provider.generate(
            AIRequest(
                messages=(
                    AIMessage(
                        role="user",
                        content="hello",
                    ),
                ),
            )
        )


def test_provider_rejects_non_orvyn_model_override():
    provider = ORVYNProvider(
        resolver=ProductionORVYNModelResolver(
            ProductionRegistry()
        ),
        runtime=CapturingRuntime(),
    )

    with pytest.raises(
        ORVYNProviderError,
        match="does not serve",
    ):
        provider.generate(
            AIRequest(
                messages=(
                    AIMessage(
                        role="user",
                        content="hello",
                    ),
                ),
                model="external-model",
            )
        )


def test_orvyn_provider_identity_is_routing_metadata_only():
    identity = orvyn_provider_identity()

    assert identity.provider_id == ORVYN_PROVIDER_ID
    assert identity.provider_type == "orvyn_model"
    assert identity.status is ProviderStatus.UNAVAILABLE
    assert AIRole.GENERAL in identity.roles
    assert AIRole.CODING in identity.roles
    assert "text.generate" in identity.capabilities

    metadata = dict(identity.metadata)

    assert metadata["model_id"] == ORVYN_MODEL_ID
    assert metadata["ownership"] == "orvyn"


def test_orvyn_provider_uses_existing_provider_registry():
    registry = ProviderRegistry()
    runtime = CapturingRuntime()

    register_orvyn_provider(
        registry,
        lambda: ORVYNProvider(
            resolver=ProductionORVYNModelResolver(
                ProductionRegistry()
            ),
            runtime=runtime,
        ),
    )

    assert registry.names() == (ORVYN_PROVIDER_ID,)

    identity = registry.get(
        ORVYN_PROVIDER_ID
    )

    assert identity is not None
    assert identity.status is ProviderStatus.UNAVAILABLE
