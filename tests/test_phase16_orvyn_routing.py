"""PHASE 16 explicit ORVYN-first routing tests."""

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
from providers.orvyn import ORVYN_PROVIDER_ID

NOW = datetime(
    2026,
    10,
    3,
    3,
    0,
    tzinfo=UTC,
)


class DeepSeekTestProvider:
    @property
    def name(self) -> str:
        return "deepseek"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="deepseek-test",
            content="external",
        )


class ORVYNTestProvider:
    @property
    def name(self) -> str:
        return ORVYN_PROVIDER_ID

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="orvyn-0.1@1",
            content="orvyn",
        )


def _authorization() -> AuthorizationResult:
    return AuthorizationResult(
        decision=AuthorizationDecision.ALLOW,
        reason="Authorized.",
    )


def _identity(
    provider_id: str,
    *,
    status: ProviderStatus = ProviderStatus.ACTIVE,
    capabilities: frozenset[str] = frozenset(
        {
            "text.generate",
        }
    ),
) -> ProviderIdentity:
    return ProviderIdentity(
        provider_id=provider_id,
        provider_type="test",
        display_name=provider_id,
        roles=frozenset(
            {
                AIRole.GENERAL,
            }
        ),
        capabilities=capabilities,
        status=status,
    )


def _task(
    *,
    constraints: tuple[str, ...] = (),
    capabilities: frozenset[str] = frozenset(
        {
            "text.generate",
        }
    ),
) -> OrchestrationTask:
    return OrchestrationTask(
        task_id="phase16-routing-task",
        request_id="phase16-routing-request",
        role=AIRole.GENERAL,
        objective="Route one provider.",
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
        requested_capabilities=capabilities,
    )


def _registry(
    *,
    orvyn_status: ProviderStatus = ProviderStatus.ACTIVE,
    orvyn_capabilities: frozenset[str] = frozenset(
        {
            "text.generate",
        }
    ),
) -> ProviderRegistry:
    registry = ProviderRegistry()

    registry.register(
        "deepseek",
        DeepSeekTestProvider,
        identity=_identity(
            "deepseek"
        ),
    )

    registry.register(
        ORVYN_PROVIDER_ID,
        ORVYNTestProvider,
        identity=_identity(
            ORVYN_PROVIDER_ID,
            status=orvyn_status,
            capabilities=orvyn_capabilities,
        ),
    )

    return registry


def test_orvyn_preference_selects_orvyn_when_eligible():
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    decision = router.route(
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

    assert "preferred" in decision.reason.lower()


@pytest.mark.parametrize(
    "status",
    (
        ProviderStatus.DISABLED,
        ProviderStatus.UNAVAILABLE,
        ProviderStatus.REVOKED,
    ),
)
def test_orvyn_preference_uses_external_when_orvyn_not_active(
    status: ProviderStatus,
):
    router = TaskRouter(
        _registry(
            orvyn_status=status
        ),
        clock=lambda: NOW,
    )

    decision = router.route(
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


def test_orvyn_preference_uses_external_when_capability_missing():
    router = TaskRouter(
        _registry(
            orvyn_capabilities=frozenset()
        ),
        clock=lambda: NOW,
    )

    decision = router.route(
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


def test_unknown_preference_is_soft_and_uses_eligible_provider():
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    decision = router.route(
        _task(
            constraints=(
                "prefer_provider:not-registered",
            )
        ),
        _authorization(),
    )

    assert (
        decision.provider.provider_id
        == "deepseek"
    )


def test_strict_orvyn_pin_does_not_fallback_when_unavailable():
    router = TaskRouter(
        _registry(
            orvyn_status=ProviderStatus.UNAVAILABLE
        ),
        clock=lambda: NOW,
    )

    with pytest.raises(
        TaskRoutingError
    ) as exc_info:
        router.route(
            _task(
                constraints=(
                    "provider:orvyn",
                )
            ),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.NO_ELIGIBLE_PROVIDER
    )


def test_provider_pin_and_preference_cannot_be_combined():
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    with pytest.raises(
        TaskRoutingError
    ) as exc_info:
        router.route(
            _task(
                constraints=(
                    "provider:orvyn",
                    "prefer_provider:orvyn",
                )
            ),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.INVALID_CONSTRAINT
    )


def test_provider_cannot_be_preferred_and_excluded():
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    with pytest.raises(
        TaskRoutingError
    ) as exc_info:
        router.route(
            _task(
                constraints=(
                    "prefer_provider:orvyn",
                    "exclude_provider:orvyn",
                )
            ),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.INVALID_CONSTRAINT
    )


def test_multiple_provider_preferences_are_rejected():
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    with pytest.raises(
        TaskRoutingError
    ) as exc_info:
        router.route(
            _task(
                constraints=(
                    "prefer_provider:orvyn",
                    "prefer_provider:deepseek",
                )
            ),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.INVALID_CONSTRAINT
    )


def test_default_phase13_deterministic_order_is_unchanged():
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    decision = router.route(
        _task(),
        _authorization(),
    )

    assert (
        decision.provider.provider_id
        == "deepseek"
    )
