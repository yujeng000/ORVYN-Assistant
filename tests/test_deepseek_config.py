"""Tests for DeepSeek configuration and secret handling."""

import pytest

from interfaces.errors import ProviderConfigurationError
from providers.deepseek.config import DeepSeekConfig


def test_missing_api_key_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    with pytest.raises(
        ProviderConfigurationError,
        match="DEEPSEEK_API_KEY is required",
    ):
        DeepSeekConfig.from_env()


def test_blank_api_key_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", "   ")

    with pytest.raises(ProviderConfigurationError):
        DeepSeekConfig.from_env()


def test_api_key_is_not_exposed_by_repr() -> None:
    credential = "unit-test-placeholder"
    config = DeepSeekConfig(api_key=credential)

    assert credential not in repr(config)


def test_configuration_loads_from_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", "unit-test-placeholder")
    monkeypatch.setenv("DEEPSEEK_MODEL", "test-model")

    config = DeepSeekConfig.from_env()

    assert config.model == "test-model"
