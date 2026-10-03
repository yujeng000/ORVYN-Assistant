"""Single composition boundary for ORVYN and external AI providers.

This module is not an application entrypoint. It assembles the existing
provider registry and task router around injected model/runtime dependencies.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from interfaces.orchestration import ProviderStatus
from interfaces.registry import (
    ProviderRegistration,
    ProviderRegistry,
)
from knowledge.models.contracts import ModelRecord
from orchestration.router import TaskRouter
from providers.orvyn import (
    ORVYN_PROVIDER_ID,
    ExecutionBoundORVYNModelResolver,
    InMemoryORVYNExecutionBindingStore,
    ORVYNArtifactVerifier,
    ORVYNAvailabilityResult,
    ORVYNModelRuntime,
    ORVYNProvider,
    ORVYNProviderAvailability,
    ORVYNRuntimeProbe,
    ProductionORVYNModelResolver,
    register_orvyn_provider,
)


class ProductionModelRegistryBoundary(Protocol):
    """Minimal read-only model-registry shape required by composition."""

    def production(
        self,
        model_id: str,
    ) -> ModelRecord | None:
        ...


@dataclass(frozen=True, slots=True)
class AIProviderComposition:
    """Components shared by the existing orchestration architecture."""

    registry: ProviderRegistry
    router: TaskRouter
    orvyn_resolver: ProductionORVYNModelResolver
    orvyn_execution_resolver: ExecutionBoundORVYNModelResolver
    orvyn_binding_store: InMemoryORVYNExecutionBindingStore
    orvyn_availability: ORVYNProviderAvailability
    initial_orvyn_availability: ORVYNAvailabilityResult

    @property
    def orvyn_status(self) -> ProviderStatus:
        return self.initial_orvyn_availability.provider_status


def compose_ai_provider_layer(
    *,
    model_registry: ProductionModelRegistryBoundary,
    orvyn_runtime: ORVYNModelRuntime,
    orvyn_runtime_probe: ORVYNRuntimeProbe,
    orvyn_artifact_verifier: ORVYNArtifactVerifier,
    external_providers: tuple[ProviderRegistration, ...] = (),
    clock: Callable[[], datetime] | None = None,
) -> AIProviderComposition:
    """Compose one provider registry and one router.

    External providers are injected as ordinary ProviderRegistration values.
    ORVYN uses the same PHASE 15 production registry. Availability binds
    an exact verified model identity; execution resolves only that binding.

    This function never creates, approves, promotes, or trains a model.
    """

    registry = ProviderRegistry()

    resolver = ProductionORVYNModelResolver(
        model_registry
    )

    binding_store = (
        InMemoryORVYNExecutionBindingStore()
    )

    execution_resolver = (
        ExecutionBoundORVYNModelResolver(
            resolver=resolver,
            artifact_verifier=(
                orvyn_artifact_verifier
            ),
            binding_store=binding_store,
        )
    )

    register_orvyn_provider(
        registry,
        lambda: ORVYNProvider(
            resolver=execution_resolver,
            runtime=orvyn_runtime,
        ),
    )

    for registration in external_providers:
        provider_id = (
            registration.identity.provider_id
        )

        if (
            provider_id.casefold()
            == ORVYN_PROVIDER_ID
        ):
            raise ValueError(
                "External provider registration cannot replace ORVYN."
            )

        registry.register(
            provider_id,
            registration.factory,
            identity=registration.identity,
        )

    availability = ORVYNProviderAvailability(
        registry=registry,
        resolver=resolver,
        artifact_verifier=(
            orvyn_artifact_verifier
        ),
        runtime_probe=orvyn_runtime_probe,
        binding_store=binding_store,
    )

    initial_availability = (
        availability.refresh()
    )

    router = (
        TaskRouter(
            registry
        )
        if clock is None
        else TaskRouter(
            registry,
            clock=clock,
        )
    )

    return AIProviderComposition(
        registry=registry,
        router=router,
        orvyn_resolver=resolver,
        orvyn_execution_resolver=(
            execution_resolver
        ),
        orvyn_binding_store=binding_store,
        orvyn_availability=availability,
        initial_orvyn_availability=(
            initial_availability
        ),
    )
