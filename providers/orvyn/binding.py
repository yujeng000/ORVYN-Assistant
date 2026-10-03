"""Bind the ORVYN provider to the existing PHASE 15 model registry."""

from typing import Protocol

from knowledge.models.contracts import (
    ModelRecord,
    ModelRegistryState,
)
from providers.orvyn.contracts import (
    ORVYN_MODEL_ID,
    ORVYNModelIdentity,
)


class ProductionModelRegistry(Protocol):
    def production(
        self,
        model_id: str,
    ) -> ModelRecord | None:
        ...


class ProductionORVYNModelResolver:
    """Read-only adapter over the existing PHASE 15 model registry."""

    def __init__(
        self,
        registry: ProductionModelRegistry,
    ) -> None:
        self._registry = registry

    def resolve(
        self,
        model_id: str = ORVYN_MODEL_ID,
    ) -> ORVYNModelIdentity | None:
        if model_id != ORVYN_MODEL_ID:
            return None

        record = self._registry.production(
            model_id
        )

        if record is None:
            return None

        if record.state is not ModelRegistryState.PRODUCTION:
            return None

        candidate = record.candidate

        if candidate.model_id != ORVYN_MODEL_ID:
            return None

        return ORVYNModelIdentity(
            model_id=candidate.model_id,
            version=candidate.version,
            artifact_reference=candidate.artifact_reference,
            artifact_hash=candidate.artifact_hash,
            base_model_reference=candidate.base_model_reference,
        )
