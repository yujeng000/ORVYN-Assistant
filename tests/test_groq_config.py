"""Tests for Groq configuration and secret handling."""

import pytest

from interfaces.errors import ProviderConfigurationError
from providers.groq.config import GroqConfig


def test_missing_api_key_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    with pytest.raises(
        ProviderConfigurationError,
        match="GROQ_API_KEY is required",
    ):
        GroqConfig.from_env()


def test_blank_api_key_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "   ")

    with pytest.raises(ProviderConfigurationError):
        GroqConfig.from_env()


def test_api_key_is_not_exposed_by_repr() -> None:
    credential = "unit-test-placeholder"
    config = GroqConfig(api_key=credential)

    assert credential not in repr(config)


def test_configuration_loads_from_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "unit-test-placeholder")
    monkeypatch.setenv("GROQ_MODEL", "test-model")

    config = GroqConfig.from_env()

    assert config.model == "test-model"
