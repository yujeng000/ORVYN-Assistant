"""ProviderRegistry integration for ORVYN-0.1."""

from interfaces.orchestration import (
    AIRole,
    ProviderIdentity,
    ProviderStatus,
)
from interfaces.registry import (
    ProviderFactory,
    ProviderRegistry,
)
from providers.orvyn.contracts import (
    ORVYN_DISPLAY_NAME,
    ORVYN_MODEL_ID,
    ORVYN_PROVIDER_ID,
)


def orvyn_provider_identity() -> ProviderIdentity:
    """Return non-secret routing metadata.

    ORVYN begins UNAVAILABLE. Availability must be established
    explicitly from a production model plus a runtime readiness probe.
    """

    return ProviderIdentity(
        provider_id=ORVYN_PROVIDER_ID,
        provider_type="orvyn_model",
        display_name=ORVYN_DISPLAY_NAME,
        roles=frozenset(
            {
                AIRole.GENERAL,
                AIRole.CODING,
                AIRole.LOGIC,
                AIRole.RESEARCH,
                AIRole.REVIEWER,
            }
        ),
        capabilities=frozenset(
            {
                "text.generate",
            }
        ),
        status=ProviderStatus.UNAVAILABLE,
        version="0.1",
        metadata=(
            ("model_id", ORVYN_MODEL_ID),
            ("ownership", "orvyn"),
            ("runtime_binding", "production_registry"),
        ),
    )


def register_orvyn_provider(
    registry: ProviderRegistry,
    factory: ProviderFactory,
) -> None:
    registry.register(
        ORVYN_PROVIDER_ID,
        factory,
        identity=orvyn_provider_identity(),
    )
