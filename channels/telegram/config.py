"""Configuration for the official Telegram Bot API channel."""

import os
from dataclasses import dataclass, field

from core.errors import ConfigurationError

DEFAULT_TELEGRAM_API_BASE_URL = "https://api.telegram.org"


@dataclass(frozen=True, slots=True)
class TelegramBotConfig:
    bot_token: str = field(repr=False)
    api_base_url: str = DEFAULT_TELEGRAM_API_BASE_URL
    poll_timeout_seconds: int = 30
    request_timeout_seconds: float = 40.0

    def __post_init__(self) -> None:
        if not self.bot_token.strip():
            raise ConfigurationError(
                "Telegram bot token must not be empty."
            )

        if (
            not self.api_base_url
            or self.api_base_url != self.api_base_url.strip()
        ):
            raise ConfigurationError(
                "Telegram api_base_url must be normalized."
            )

        if self.poll_timeout_seconds <= 0:
            raise ConfigurationError(
                "Telegram poll timeout must be positive."
            )

        if self.request_timeout_seconds <= 0:
            raise ConfigurationError(
                "Telegram request timeout must be positive."
            )

    @classmethod
    def from_env(cls) -> "TelegramBotConfig":
        return cls(
            bot_token=os.getenv(
                "TELEGRAM_BOT_TOKEN",
                "",
            ),
            api_base_url=os.getenv(
                "TELEGRAM_API_BASE_URL",
                DEFAULT_TELEGRAM_API_BASE_URL,
            ).strip(),
        )
