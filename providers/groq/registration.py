"""Groq registration for the existing provider registry."""

from interfaces.orchestration import (
    AIRole,
    ProviderIdentity,
    ProviderStatus,
)
from interfaces.registry import (
    ProviderRegistration,
    ProviderRegistry,
)
from providers.groq.config import GroqConfig
from providers.groq.provider import GroqProvider

GROQ_PROVIDER_ID = "groq"


def groq_provider_identity() -> ProviderIdentity:
    """Return the stable Groq provider identity."""

    return ProviderIdentity(
        provider_id=GROQ_PROVIDER_ID,
        provider_type="external_api",
        display_name="Groq",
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
        status=ProviderStatus.ACTIVE,
        metadata=(
            ("configuration", "environment"),
            ("ownership", "external"),
        ),
    )


def groq_provider_registration(
    *,
    config: GroqConfig,
) -> ProviderRegistration:
    """Build a non-secret Groq registration for composition injection."""

    return ProviderRegistration(
        identity=groq_provider_identity(),
        factory=lambda: GroqProvider(config),
    )


def register_groq_provider(
    registry: ProviderRegistry,
    *,
    config: GroqConfig,
) -> None:
    """Register Groq through the existing provider registry."""

    registry.register(
        GROQ_PROVIDER_ID,
        lambda: GroqProvider(config),
        identity=groq_provider_identity(),
    )
