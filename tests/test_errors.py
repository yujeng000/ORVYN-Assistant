"""Tests for ORVYN exception hierarchy."""

from core.errors import ConfigurationError, InitializationError, OrvynError


def test_configuration_error_is_orvyn_error() -> None:
    assert issubclass(ConfigurationError, OrvynError)


def test_initialization_error_is_orvyn_error() -> None:
    assert issubclass(InitializationError, OrvynError)
