"""DeepSeek-specific configuration loaded without embedding secrets."""

import os
from dataclasses import dataclass, field

from interfaces.errors import ProviderConfigurationError

DEFAULT_DEEPSEEK_MODEL = "deepseek-v4-flash"
DEEPSEEK_BASE_URL = "https://api.deepseek.com"


@dataclass(frozen=True, slots=True)
class DeepSeekConfig:
    """Configuration owned exclusively by the DeepSeek adapter."""

    api_key: str = field(repr=False)
    model: str = DEFAULT_DEEPSEEK_MODEL
    base_url: str = DEEPSEEK_BASE_URL
    timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        if not self.api_key.strip():
            raise ProviderConfigurationError(
                "DEEPSEEK_API_KEY is required for the DeepSeek provider."
            )

        if not self.model.strip():
            raise ProviderConfigurationError("DeepSeek model must not be empty.")

        if self.timeout_seconds <= 0:
            raise ProviderConfigurationError(
                "DeepSeek timeout_seconds must be greater than zero."
            )

    @classmethod
    def from_env(cls) -> "DeepSeekConfig":
        """Load DeepSeek configuration from environment variables."""

        api_key = os.getenv("DEEPSEEK_API_KEY", "")
        model = os.getenv("DEEPSEEK_MODEL", DEFAULT_DEEPSEEK_MODEL).strip()

        return cls(api_key=api_key, model=model)
