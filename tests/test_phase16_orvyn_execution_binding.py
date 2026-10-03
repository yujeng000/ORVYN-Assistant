"""PHASE 16 ORVYN execution-time binding tests."""

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytest

from interfaces.orchestration import (
    ProviderStatus,
)
from interfaces.provider import (
    AIMessage,
    AIRequest,
)
from knowledge.models.contracts import (
    ModelEvaluationDecision,
    ModelRecord,
    ModelRegistryState,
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
    ExecutionBoundORVYNModelResolver,
    InMemoryORVYNExecutionBindingStore,
    LocalFileORVYNArtifactVerifier,
    ORVYNExecutionBinding,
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
    6,
    0,
    tzinfo=UTC,
)


def _digest(
    content: bytes,
) -> str:
    return hashlib.sha256(
        content
    ).hexdigest()


def _identity(
    *,
    version: int = 1,
    artifact_reference: str = "artifact://orvyn-0.1/v1",
    artifact_hash: str = "a" * 64,
) -> ORVYNModelIdentity:
    return ORVYNModelIdentity(
        model_id=ORVYN_MODEL_ID,
        version=version,
        artifact_reference=artifact_reference,
        artifact_hash=artifact_hash,
        base_model_reference="foundation:test",
    )


@dataclass
class MutableResolver:
    model: ORVYNModelIdentity | None

    def resolve(
        self,
        model_id: str = ORVYN_MODEL_ID,
    ) -> ORVYNModelIdentity | None:
        if model_id != ORVYN_MODEL_ID:
            return None

        return self.model


def _bound_store(
    model: ORVYNModelIdentity,
) -> InMemoryORVYNExecutionBindingStore:
    store = (
        InMemoryORVYNExecutionBindingStore()
    )

    store.publish(
        ORVYNExecutionBinding(
            model=model,
            artifact_hash=model.artifact_hash,
        )
    )

    return store


def test_execution_resolver_requires_verified_binding():
    model = _identity()

    resolver = (
        ExecutionBoundORVYNModelResolver(
            resolver=MutableResolver(
                model
            ),
            artifact_verifier=(
                AcceptingArtifactVerifier()
            ),
            binding_store=(
                InMemoryORVYNExecutionBindingStore()
            ),
        )
    )

    assert resolver.resolve() is None


def test_production_identity_change_invalidates_binding():
    original = _identity(
        version=1,
    )

    source = MutableResolver(
        original
    )

    resolver = (
        ExecutionBoundORVYNModelResolver(
            resolver=source,
            artifact_verifier=(
                AcceptingArtifactVerifier()
            ),
            binding_store=_bound_store(
                original
            ),
        )
    )

    assert resolver.resolve() == original

    source.model = _identity(
        version=2,
        artifact_reference=(
            "artifact://orvyn-0.1/v2"
        ),
        artifact_hash="b" * 64,
    )

    assert resolver.resolve() is None


def test_artifact_mutation_after_binding_fails_execution_resolution(
    tmp_path: Path,
):
    original_bytes = (
        b"verified-orvyn-artifact"
    )

    artifact = tmp_path / "model.bin"

    artifact.write_bytes(
        original_bytes
    )

    model = _identity(
        artifact_reference=artifact.as_uri(),
        artifact_hash=_digest(
            original_bytes
        ),
    )

    verifier = LocalFileORVYNArtifactVerifier(
        allowed_root=tmp_path,
    )

    resolver = (
        ExecutionBoundORVYNModelResolver(
            resolver=MutableResolver(
                model
            ),
            artifact_verifier=verifier,
            binding_store=_bound_store(
                model
            ),
        )
    )

    assert resolver.resolve() == model

    artifact.write_bytes(
        b"mutated-after-readiness"
    )

    assert resolver.resolve() is None


def _record(
    *,
    version: int,
    artifact_hash: str,
) -> ModelRecord:
    candidate = ModelCandidate(
        candidate_id=(
            f"phase16-binding-v{version}"
        ),
        model_id=ORVYN_MODEL_ID,
        version=version,
        base_model_reference="foundation:test",
        artifact_reference=(
            f"artifact://orvyn-0.1/v{version}"
        ),
        artifact_hash=artifact_hash,
        dataset_id="phase16-binding-dataset",
        dataset_version=1,
        training_job_id="phase16-binding-job",
        created_at=NOW,
    )

    return ModelRecord(
        candidate=candidate,
        state=ModelRegistryState.PRODUCTION,
        updated_at=NOW,
        evaluation_reference=(
            f"evaluation-v{version}"
        ),
        evaluation_decision=(
            ModelEvaluationDecision.PASS
        ),
        approval_reference=(
            f"approval-v{version}"
        ),
    )


@dataclass
class MutableProductionRegistry:
    record: ModelRecord | None

    def production(
        self,
        model_id: str,
    ) -> ModelRecord | None:
        if model_id != ORVYN_MODEL_ID:
            return None

        return self.record


@dataclass
class TestRuntime:
    calls: int = 0

    @property
    def runtime_id(self) -> str:
        return "phase16-binding-runtime"

    def generate(
        self,
        request: ORVYNInferenceRequest,
    ) -> ORVYNInferenceResult:
        self.calls += 1

        return ORVYNInferenceResult(
            model_id=request.model.model_id,
            model_version=request.model.version,
            content="bound runtime response",
            finish_reason="stop",
        )


class ReadyProbe:
    def available(
        self,
        model: ORVYNModelIdentity,
    ) -> bool:
        return True


def test_composed_provider_rejects_new_production_identity_without_refresh():
    model_registry = MutableProductionRegistry(
        record=_record(
            version=1,
            artifact_hash="c" * 64,
        )
    )

    runtime = TestRuntime()

    composition = compose_ai_provider_layer(
        model_registry=model_registry,
        orvyn_runtime=runtime,
        orvyn_runtime_probe=ReadyProbe(),
        orvyn_artifact_verifier=(
            AcceptingArtifactVerifier()
        ),
    )

    assert (
        composition.orvyn_status
        is ProviderStatus.ACTIVE
    )

    binding = (
        composition.orvyn_binding_store.current()
    )

    assert binding is not None
    assert binding.model.version == 1

    model_registry.record = _record(
        version=2,
        artifact_hash="d" * 64,
    )

    provider = composition.registry.create(
        ORVYN_PROVIDER_ID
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
                        content="Execute.",
                    ),
                ),
            )
        )

    assert runtime.calls == 0


def test_refresh_to_unavailable_clears_execution_binding():
    model_registry = MutableProductionRegistry(
        record=_record(
            version=1,
            artifact_hash="e" * 64,
        )
    )

    composition = compose_ai_provider_layer(
        model_registry=model_registry,
        orvyn_runtime=TestRuntime(),
        orvyn_runtime_probe=ReadyProbe(),
        orvyn_artifact_verifier=(
            AcceptingArtifactVerifier()
        ),
    )

    assert (
        composition.orvyn_binding_store.current()
        is not None
    )

    model_registry.record = None

    result = (
        composition.orvyn_availability.refresh()
    )

    assert (
        result.provider_status
        is ProviderStatus.UNAVAILABLE
    )

    assert (
        composition.orvyn_binding_store.current()
        is None
    )
