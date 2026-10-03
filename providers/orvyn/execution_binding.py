"""Execution-time binding for verified ORVYN production models."""

from dataclasses import dataclass
from hmac import compare_digest
from typing import Protocol

from providers.orvyn.contracts import (
    ORVYN_MODEL_ID,
    ORVYNModelIdentity,
    ORVYNModelResolver,
)
from providers.orvyn.integrity import (
    ORVYNArtifactVerifier,
    verification_matches_model,
)


@dataclass(frozen=True, slots=True)
class ORVYNExecutionBinding:
    """Snapshot of the model identity verified during availability."""

    model: ORVYNModelIdentity
    artifact_hash: str

    def __post_init__(self) -> None:
        if not compare_digest(
            self.artifact_hash,
            self.model.artifact_hash,
        ):
            raise ValueError(
                "execution binding hash must match model identity."
            )


class ORVYNExecutionBindingStore(Protocol):
    def current(
        self,
    ) -> ORVYNExecutionBinding | None:
        ...

    def publish(
        self,
        binding: ORVYNExecutionBinding,
    ) -> None:
        ...

    def clear(self) -> None:
        ...


class InMemoryORVYNExecutionBindingStore:
    """Process-local binding store. It grants no model lifecycle authority."""

    def __init__(self) -> None:
        self._binding: (
            ORVYNExecutionBinding | None
        ) = None

    def current(
        self,
    ) -> ORVYNExecutionBinding | None:
        return self._binding

    def publish(
        self,
        binding: ORVYNExecutionBinding,
    ) -> None:
        self._binding = binding

    def clear(self) -> None:
        self._binding = None


class ExecutionBoundORVYNModelResolver:
    """Resolve only the exact model that passed readiness verification.

    Artifact integrity is verified again immediately before inference
    resolution is released to the provider.
    """

    def __init__(
        self,
        *,
        resolver: ORVYNModelResolver,
        artifact_verifier: ORVYNArtifactVerifier,
        binding_store: ORVYNExecutionBindingStore,
    ) -> None:
        self._resolver = resolver
        self._artifact_verifier = (
            artifact_verifier
        )
        self._binding_store = binding_store

    def resolve(
        self,
        model_id: str = ORVYN_MODEL_ID,
    ) -> ORVYNModelIdentity | None:
        if model_id != ORVYN_MODEL_ID:
            return None

        binding = self._binding_store.current()

        if binding is None:
            return None

        model = self._resolver.resolve(
            model_id
        )

        if model is None:
            return None

        if model != binding.model:
            return None

        if not compare_digest(
            model.artifact_hash,
            binding.artifact_hash,
        ):
            return None

        try:
            verification = (
                self._artifact_verifier.verify(
                    model
                )
            )
        except Exception:
            return None

        if not verification_matches_model(
            verification,
            model,
        ):
            return None

        if (
            verification.actual_hash is None
            or not compare_digest(
                verification.actual_hash,
                binding.artifact_hash,
            )
        ):
            return None

        return model
