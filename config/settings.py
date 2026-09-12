"""Minimal environment-based settings for ORVYN-Assistant."""

import os
from dataclasses import dataclass

from core.errors import ConfigurationError

_ALLOWED_ENVIRONMENTS = {"development", "test", "production"}
_ALLOWED_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


@dataclass(frozen=True, slots=True)
class Settings:
    """Validated foundation settings."""

    environment: str
    log_level: str


def load_settings() -> Settings:
    """Load and validate ORVYN settings from environment variables."""

    environment = os.getenv("ORVYN_ENV", "development").strip().lower()
    log_level = os.getenv("ORVYN_LOG_LEVEL", "INFO").strip().upper()

    if environment not in _ALLOWED_ENVIRONMENTS:
        raise ConfigurationError(
            f"Invalid ORVYN_ENV: {environment!r}. "
            f"Allowed: {sorted(_ALLOWED_ENVIRONMENTS)}"
        )

    if log_level not in _ALLOWED_LOG_LEVELS:
        raise ConfigurationError(
            f"Invalid ORVYN_LOG_LEVEL: {log_level!r}. "
            f"Allowed: {sorted(_ALLOWED_LOG_LEVELS)}"
        )

    return Settings(
        environment=environment,
        log_level=log_level,
    )
