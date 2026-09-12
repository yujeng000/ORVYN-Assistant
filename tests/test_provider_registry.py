"""Tests for provider registration without concrete-provider coupling."""

import pytest

from interfaces.provider import AIRequest, AIResponse
from interfaces.registry import ProviderRegistry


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


def test_registry_creates_registered_provider() -> None:
    registry = ProviderRegistry()
    registry.register("dummy", DummyProvider)

    provider = registry.create("DUMMY")

    assert provider.name == "dummy"
    assert registry.names() == ("dummy",)


def test_registry_rejects_duplicate_name() -> None:
    registry = ProviderRegistry()
    registry.register("dummy", DummyProvider)

    with pytest.raises(ValueError):
        registry.register("dummy", DummyProvider)


def test_registry_rejects_unknown_provider() -> None:
    registry = ProviderRegistry()

    with pytest.raises(KeyError):
        registry.create("missing")
