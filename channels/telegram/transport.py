"""Official Telegram Bot API outbound transport."""

import json
from collections.abc import Mapping
from typing import Any, Protocol, cast
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from channels.base.contracts import OutgoingMessage
from channels.telegram.config import TelegramBotConfig


class TelegramTransportError(RuntimeError):
    """Transport error without exposing the bot token."""


class TelegramHttpTransport(Protocol):
    def post_form(
        self,
        *,
        url: str,
        data: Mapping[str, str],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        ...


class StdlibTelegramHttpTransport:
    def post_form(
        self,
        *,
        url: str,
        data: Mapping[str, str],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        request = Request(
            url=url,
            data=urlencode(data).encode("utf-8"),
            headers={
                "Accept": "application/json",
                "User-Agent": "ORVYN-Assistant/0.1",
            },
            method="POST",
        )

        try:
            with urlopen(
                request,
                timeout=timeout_seconds,
            ) as response:
                raw = response.read()
        except HTTPError as exc:
            raise TelegramTransportError(
                f"Telegram request failed with status {exc.code}."
            ) from None
        except URLError:
            raise TelegramTransportError(
                "Telegram request failed."
            ) from None

        try:
            decoded: Any = json.loads(
                raw.decode("utf-8")
            )
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
        ):
            raise TelegramTransportError(
                "Telegram returned invalid JSON."
            ) from None

        if not isinstance(decoded, dict):
            raise TelegramTransportError(
                "Telegram returned an unexpected response."
            )

        return cast(dict[str, Any], decoded)


class TelegramBotApiTransport:
    def __init__(
        self,
        config: TelegramBotConfig,
        *,
        transport: TelegramHttpTransport | None = None,
    ) -> None:
        self._config = config
        self._transport = (
            transport
            or StdlibTelegramHttpTransport()
        )

    def send(
        self,
        message: OutgoingMessage,
    ) -> None:
        response = self._transport.post_form(
            url=self._method_url("sendMessage"),
            data={
                "chat_id": message.recipient_id,
                "text": message.text,
            },
            timeout_seconds=(
                self._config.request_timeout_seconds
            ),
        )

        if response.get("ok") is not True:
            raise TelegramTransportError(
                "Telegram rejected the outbound message."
            )

        result = response.get("result")

        if (
            not isinstance(result, dict)
            or not isinstance(
                result.get("message_id"),
                int,
            )
        ):
            raise TelegramTransportError(
                "Telegram returned an invalid message result."
            )

    def _method_url(
        self,
        method: str,
    ) -> str:
        return (
            f"{self._config.api_base_url.rstrip('/')}/"
            f"bot{self._config.bot_token}/{method}"
        )
