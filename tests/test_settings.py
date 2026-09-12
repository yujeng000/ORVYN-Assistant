"""Tests for ORVYN foundation configuration."""

import pytest

from config.settings import load_settings
from core.errors import ConfigurationError


def test_default_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ORVYN_ENV", raising=False)
    monkeypatch.delenv("ORVYN_LOG_LEVEL", raising=False)

    settings = load_settings()

    assert settings.environment == "development"
    assert settings.log_level == "INFO"


def test_settings_normalize_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ORVYN_ENV", " TEST ")
    monkeypatch.setenv("ORVYN_LOG_LEVEL", " debug ")

    settings = load_settings()

    assert settings.environment == "test"
    assert settings.log_level == "DEBUG"


def test_invalid_environment_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ORVYN_ENV", "invalid")

    with pytest.raises(ConfigurationError):
        load_settings()


def test_invalid_log_level_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ORVYN_LOG_LEVEL", "TRACE")

    with pytest.raises(ConfigurationError):
        load_settings()
