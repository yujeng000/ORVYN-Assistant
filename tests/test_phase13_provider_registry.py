"""PHASE 13 tests for provider registry metadata and lifecycle."""

import pytest

from interfaces.orchestration import (
    AIRole,
    ProviderIdentity,
    ProviderStatus,
)
from interfaces.provider import AIRequest, AIResponse
from interfaces.registry import ProviderRegistry


class DummyProvider:
    @property
    def name(self) -> str:
        return "dummy"

    def generate(self, request: AIRequest) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model=request.model or "dummy-model",
            content="dummy",
        )


class WrongProvider:
    @property
    def name(self) -> str:
        return "wrong"

    def generate(self, request: AIRequest) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model=request.model or "wrong-model",
            content="wrong",
        )


def _identity(
    *,
    status: ProviderStatus = ProviderStatus.ACTIVE,
) -> ProviderIdentity:
    return ProviderIdentity(
        provider_id="dummy",
        provider_type="test",
        display_name="Dummy Provider",
        roles=frozenset(
            {
                AIRole.GENERAL,
                AIRole.CODING,
            }
        ),
        capabilities=frozenset(
            {
                "text.generate",
                "code.generate",
            }
        ),
        status=status,
        version="1",
    )


def test_registry_preserves_legacy_registration_behavior() -> None:
    registry = ProviderRegistry()

    registry.register(
        "dummy",
        DummyProvider,
    )

    provider = registry.create("DUMMY")

    assert provider.name == "dummy"
    assert registry.names() == ("dummy",)

    identity = registry.get("dummy")

    assert identity is not None
    assert identity.provider_id == "dummy"
    assert identity.status is ProviderStatus.ACTIVE
    assert identity.roles == frozenset({AIRole.GENERAL})


def test_registry_registers_explicit_provider_identity() -> None:
    registry = ProviderRegistry()

    registry.register(
        "dummy",
        DummyProvider,
        identity=_identity(),
    )

    assert registry.get("dummy") == _identity()
    assert registry.list() == (_identity(),)


def test_registry_rejects_identity_name_mismatch() -> None:
    registry = ProviderRegistry()

    with pytest.raises(
        ValueError,
        match="identity must match",
    ):
        registry.register(
            "dummy",
            DummyProvider,
            identity=ProviderIdentity(
                provider_id="other",
                provider_type="test",
                display_name="Other",
                roles=frozenset(
                    {
                        AIRole.GENERAL,
                    }
                ),
                capabilities=frozenset(),
            ),
        )


def test_registry_unregisters_provider() -> None:
    registry = ProviderRegistry()
    registry.register(
        "dummy",
        DummyProvider,
        identity=_identity(),
    )

    assert registry.unregister("dummy") is True
    assert registry.unregister("dummy") is False
    assert registry.get("dummy") is None
    assert registry.names() == ()


@pytest.mark.parametrize(
    "status",
    (
        ProviderStatus.DISABLED,
        ProviderStatus.UNAVAILABLE,
        ProviderStatus.REVOKED,
    ),
)
def test_non_active_provider_cannot_be_created(
    status: ProviderStatus,
) -> None:
    registry = ProviderRegistry()
    registry.register(
        "dummy",
        DummyProvider,
        identity=_identity(status=status),
    )

    with pytest.raises(
        RuntimeError,
        match="not active",
    ):
        registry.create("dummy")


def test_registry_status_can_transition_without_factory_change() -> None:
    registry = ProviderRegistry()
    registry.register(
        "dummy",
        DummyProvider,
        identity=_identity(),
    )

    registry.set_status(
        "dummy",
        ProviderStatus.UNAVAILABLE,
    )

    unavailable = registry.get("dummy")

    assert unavailable is not None
    assert unavailable.status is ProviderStatus.UNAVAILABLE

    registry.set_status(
        "dummy",
        ProviderStatus.ACTIVE,
    )

    provider = registry.create("dummy")

    assert provider.name == "dummy"


def test_find_by_role_returns_only_active_matches_by_default() -> None:
    registry = ProviderRegistry()
    registry.register(
        "dummy",
        DummyProvider,
        identity=_identity(),
    )

    assert registry.find_by_role(
        AIRole.CODING
    ) == (_identity(),)

    registry.set_status(
        "dummy",
        ProviderStatus.DISABLED,
    )

    assert registry.find_by_role(
        AIRole.CODING
    ) == ()

    disabled = registry.find_by_role(
        AIRole.CODING,
        active_only=False,
    )

    assert len(disabled) == 1
    assert disabled[0].status is ProviderStatus.DISABLED


def test_find_by_capability_returns_matching_provider() -> None:
    registry = ProviderRegistry()
    registry.register(
        "dummy",
        DummyProvider,
        identity=_identity(),
    )

    assert registry.find_by_capability(
        "code.generate"
    ) == (_identity(),)

    assert registry.find_by_capability(
        "missing.capability"
    ) == ()


def test_find_by_capability_rejects_blank_capability() -> None:
    registry = ProviderRegistry()

    with pytest.raises(
        ValueError,
        match="capability must not be empty",
    ):
        registry.find_by_capability("   ")


def test_factory_provider_identity_mismatch_fails_closed() -> None:
    registry = ProviderRegistry()

    registry.register(
        "dummy",
        WrongProvider,
        identity=_identity(),
    )

    with pytest.raises(
        RuntimeError,
        match="mismatched provider identity",
    ):
        registry.create("dummy")
