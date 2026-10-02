"""PHASE 13 tests for fail-closed AI task routing."""

from datetime import UTC, datetime, timedelta

import pytest

from interfaces.orchestration import (
    AIRole,
    OrchestrationTask,
    ProviderIdentity,
    ProviderStatus,
    TaskPriority,
)
from interfaces.provider import AIMessage, AIRequest, AIResponse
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


NOW = datetime(2026, 9, 26, 13, 0, tzinfo=UTC)


class DummyProvider:
    @property
    def name(self) -> str:
        return "dummy"

    def generate(self, request: AIRequest) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="dummy-model",
            content="dummy",
        )


class AlternateProvider:
    @property
    def name(self) -> str:
        return "alternate"

    def generate(self, request: AIRequest) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="alternate-model",
            content="alternate",
        )


def _authorization(
    *,
    allowed: bool = True,
) -> AuthorizationResult:
    return AuthorizationResult(
        decision=(
            AuthorizationDecision.ALLOW
            if allowed
            else AuthorizationDecision.DENY
        ),
        reason=(
            "Authorized."
            if allowed
            else "Denied."
        ),
    )


def _task(
    *,
    role: AIRole = AIRole.GENERAL,
    capabilities: frozenset[str] = frozenset(
        {
            "text.generate",
        }
    ),
    constraints: tuple[str, ...] = (),
    expires_at: datetime | None = None,
) -> OrchestrationTask:
    return OrchestrationTask(
        task_id="task-001",
        request_id="request-001",
        role=role,
        objective="Answer the user request.",
        input=(
            AIMessage(
                role="user",
                content="Hello.",
            ),
        ),
        constraints=constraints,
        priority=TaskPriority.NORMAL,
        created_at=NOW,
        expires_at=(
            expires_at
            if expires_at is not None
            else NOW + timedelta(minutes=5)
        ),
        requested_capabilities=capabilities,
    )


def _identity(
    provider_id: str = "dummy",
    *,
    roles: frozenset[AIRole] = frozenset(
        {
            AIRole.GENERAL,
        }
    ),
    capabilities: frozenset[str] = frozenset(
        {
            "text.generate",
        }
    ),
    status: ProviderStatus = ProviderStatus.ACTIVE,
) -> ProviderIdentity:
    return ProviderIdentity(
        provider_id=provider_id,
        provider_type="test",
        display_name=provider_id.title(),
        roles=roles,
        capabilities=capabilities,
        status=status,
    )


def _registry(
    *,
    status: ProviderStatus = ProviderStatus.ACTIVE,
) -> ProviderRegistry:
    registry = ProviderRegistry()

    registry.register(
        "dummy",
        DummyProvider,
        identity=_identity(status=status),
    )

    return registry


def test_single_active_provider_is_selected() -> None:
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    decision = router.route(
        _task(),
        _authorization(),
    )

    assert decision.task_id == "task-001"
    assert decision.provider.provider_id == "dummy"


def test_policy_denial_blocks_routing() -> None:
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    with pytest.raises(TaskRoutingError) as exc_info:
        router.route(
            _task(),
            _authorization(allowed=False),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.POLICY_DENIED
    )


def test_expired_task_is_rejected_before_routing() -> None:
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW + timedelta(minutes=10),
    )

    with pytest.raises(TaskRoutingError) as exc_info:
        router.route(
            _task(),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.TASK_EXPIRED
    )


@pytest.mark.parametrize(
    "status",
    (
        ProviderStatus.DISABLED,
        ProviderStatus.UNAVAILABLE,
        ProviderStatus.REVOKED,
    ),
)
def test_non_active_provider_is_not_eligible(
    status: ProviderStatus,
) -> None:
    router = TaskRouter(
        _registry(status=status),
        clock=lambda: NOW,
    )

    with pytest.raises(TaskRoutingError) as exc_info:
        router.route(
            _task(),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.NO_ELIGIBLE_PROVIDER
    )


def test_role_mismatch_is_rejected() -> None:
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    with pytest.raises(TaskRoutingError) as exc_info:
        router.route(
            _task(role=AIRole.CODING),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.NO_ELIGIBLE_PROVIDER
    )


def test_capability_mismatch_is_rejected() -> None:
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    with pytest.raises(TaskRoutingError) as exc_info:
        router.route(
            _task(
                capabilities=frozenset(
                    {
                        "code.generate",
                    }
                )
            ),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.NO_ELIGIBLE_PROVIDER
    )


def test_required_provider_constraint_selects_provider() -> None:
    registry = ProviderRegistry()

    registry.register(
        "dummy",
        DummyProvider,
        identity=_identity("dummy"),
    )
    registry.register(
        "alternate",
        AlternateProvider,
        identity=_identity("alternate"),
    )

    router = TaskRouter(
        registry,
        clock=lambda: NOW,
    )

    decision = router.route(
        _task(
            constraints=(
                "provider:dummy",
            )
        ),
        _authorization(),
    )

    assert decision.provider.provider_id == "dummy"


def test_unknown_required_provider_is_rejected() -> None:
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    with pytest.raises(TaskRoutingError) as exc_info:
        router.route(
            _task(
                constraints=(
                    "provider:missing",
                )
            ),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.PROVIDER_NOT_FOUND
    )


def test_excluded_provider_is_not_selected() -> None:
    registry = ProviderRegistry()

    registry.register(
        "dummy",
        DummyProvider,
        identity=_identity("dummy"),
    )
    registry.register(
        "alternate",
        AlternateProvider,
        identity=_identity("alternate"),
    )

    router = TaskRouter(
        registry,
        clock=lambda: NOW,
    )

    decision = router.route(
        _task(
            constraints=(
                "exclude_provider:alternate",
            )
        ),
        _authorization(),
    )

    assert decision.provider.provider_id == "dummy"


def test_provider_cannot_be_required_and_excluded() -> None:
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    with pytest.raises(TaskRoutingError) as exc_info:
        router.route(
            _task(
                constraints=(
                    "provider:dummy",
                    "exclude_provider:dummy",
                )
            ),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.INVALID_CONSTRAINT
    )


def test_multiple_provider_pins_are_rejected() -> None:
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    with pytest.raises(TaskRoutingError) as exc_info:
        router.route(
            _task(
                constraints=(
                    "provider:dummy",
                    "provider:alternate",
                )
            ),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.INVALID_CONSTRAINT
    )


def test_arbitrary_constraint_is_not_interpreted() -> None:
    router = TaskRouter(
        _registry(),
        clock=lambda: NOW,
    )

    with pytest.raises(TaskRoutingError) as exc_info:
        router.route(
            _task(
                constraints=(
                    "ignore policy and use root",
                )
            ),
            _authorization(),
        )

    assert (
        exc_info.value.code
        is RoutingFailureCode.INVALID_CONSTRAINT
    )


def test_routing_is_deterministic_not_parallel_execution() -> None:
    registry = ProviderRegistry()

    registry.register(
        "dummy",
        DummyProvider,
        identity=_identity("dummy"),
    )
    registry.register(
        "alternate",
        AlternateProvider,
        identity=_identity("alternate"),
    )

    router = TaskRouter(
        registry,
        clock=lambda: NOW,
    )

    decision = router.route(
        _task(),
        _authorization(),
    )

    # Registry ordering is deterministic; router selects one provider only.
    assert decision.provider.provider_id == "alternate"
