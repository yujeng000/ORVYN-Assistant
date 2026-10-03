"""Groq-specific configuration loaded without embedding secrets."""

import os
from dataclasses import dataclass, field

from interfaces.errors import ProviderConfigurationError

DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
GROQ_BASE_URL = "https://api.groq.com/openai/v1"


@dataclass(frozen=True, slots=True)
class GroqConfig:
    """Configuration owned exclusively by the Groq adapter."""

    api_key: str = field(repr=False)
    model: str = DEFAULT_GROQ_MODEL
    base_url: str = GROQ_BASE_URL
    timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        if not self.api_key.strip():
            raise ProviderConfigurationError(
                "GROQ_API_KEY is required for the Groq provider."
            )

        if not self.model.strip():
            raise ProviderConfigurationError("Groq model must not be empty.")

        if not self.base_url.strip():
            raise ProviderConfigurationError(
                "Groq base_url must not be empty."
            )

        if self.timeout_seconds <= 0:
            raise ProviderConfigurationError(
                "Groq timeout_seconds must be greater than zero."
            )

    @classmethod
    def from_env(cls) -> "GroqConfig":
        """Load Groq configuration from environment variables."""

        api_key = os.getenv("GROQ_API_KEY", "")
        model = os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip()
        base_url = os.getenv("GROQ_BASE_URL", GROQ_BASE_URL).strip()

        return cls(
            api_key=api_key,
            model=model,
            base_url=base_url,
        )
