"""Groq registration and routing integration tests."""

from datetime import UTC, datetime, timedelta

import pytest

from interfaces.orchestration import (
    AIRole,
    OrchestrationTask,
    ProviderStatus,
    TaskPriority,
)
from interfaces.provider import AIMessage
from interfaces.registry import ProviderRegistry
from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
)
from orchestration.router import (
    RoutingFailureCode,
    TaskRouter,
    TaskRoutingError,
)
from providers.groq.config import GroqConfig
from providers.groq.registration import (
    GROQ_PROVIDER_ID,
    groq_provider_identity,
    register_groq_provider,
)


def _authorization() -> AuthorizationResult:
    return AuthorizationResult(
        decision=AuthorizationDecision.ALLOW,
        reason="Authorized.",
    )


def _task(
    *,
    constraints: tuple[str, ...] = (),
) -> OrchestrationTask:
    return OrchestrationTask(
        task_id="groq-routing-test",
        request_id="groq-request-test",
        role=AIRole.GENERAL,
        objective="test groq routing",
        input=(AIMessage(role="user", content="test routing"),),
        constraints=constraints,
        priority=TaskPriority.NORMAL,
        created_at=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        requested_capabilities=frozenset(
            {
                "text.generate",
            }
        ),
    )


def test_groq_identity_contains_no_secret() -> None:
    identity = groq_provider_identity()

    assert identity.provider_id == "groq"
    assert identity.status is ProviderStatus.ACTIVE
    assert "text.generate" in identity.capabilities

    rendered = repr(identity)

    assert "api_key" not in rendered.casefold()
    assert "bearer" not in rendered.casefold()


def test_groq_registers_in_existing_registry() -> None:
    registry = ProviderRegistry()

    register_groq_provider(
        registry,
        config=GroqConfig(
            api_key="unit-test-placeholder",
        ),
    )

    identity = registry.get(
        GROQ_PROVIDER_ID
    )

    assert identity is not None
    assert identity.provider_id == GROQ_PROVIDER_ID
    assert identity.status is ProviderStatus.ACTIVE

    provider = registry.create(
        GROQ_PROVIDER_ID
    )

    assert provider.name == GROQ_PROVIDER_ID


def test_router_can_soft_prefer_groq() -> None:
    registry = ProviderRegistry()

    register_groq_provider(
        registry,
        config=GroqConfig(
            api_key="unit-test-placeholder",
        ),
    )

    router = TaskRouter(
        registry
    )

    decision = router.route(
        _task(
            constraints=(
                "prefer_provider:groq",
            )
        ),
        _authorization(),
    )

    assert decision.provider.provider_id == GROQ_PROVIDER_ID


def test_disabled_groq_is_not_eligible() -> None:
    registry = ProviderRegistry()

    register_groq_provider(
        registry,
        config=GroqConfig(
            api_key="unit-test-placeholder",
        ),
    )

    registry.set_status(
        GROQ_PROVIDER_ID,
        ProviderStatus.DISABLED,
    )

    router = TaskRouter(
        registry
    )

    with pytest.raises(
        TaskRoutingError
    ) as exc_info:
        router.route(
            _task(
                constraints=(
                    "provider:groq",
                )
            ),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.NO_ELIGIBLE_PROVIDER
    )
