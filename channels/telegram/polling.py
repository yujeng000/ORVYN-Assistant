"""Telegram long-polling and update validation."""

import json
from datetime import UTC, datetime
from typing import Any, Protocol, cast
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from channels.base.contracts import IncomingMessage
from channels.telegram.config import TelegramBotConfig
from channels.telegram.transport import TelegramTransportError


class TelegramUpdateSource(Protocol):
    def get_updates(
        self,
        *,
        offset: int,
    ) -> list[dict[str, Any]]:
        ...


class TelegramBotApiUpdateSource:
    def __init__(
        self,
        config: TelegramBotConfig,
    ) -> None:
        self._config = config

    def get_updates(
        self,
        *,
        offset: int,
    ) -> list[dict[str, Any]]:
        query = urlencode(
            {
                "offset": str(offset),
                "timeout": str(
                    self._config.poll_timeout_seconds
                ),
                "allowed_updates": json.dumps(
                    ["message"],
                    separators=(",", ":"),
                ),
            }
        )

        url = (
            f"{self._config.api_base_url.rstrip('/')}/"
            f"bot{self._config.bot_token}/getUpdates?"
            f"{query}"
        )

        request = Request(
            url=url,
            headers={
                "Accept": "application/json",
                "User-Agent": "ORVYN-Assistant/0.1",
            },
            method="GET",
        )

        try:
            with urlopen(
                request,
                timeout=(
                    self._config.request_timeout_seconds
                    + self._config.poll_timeout_seconds
                ),
            ) as response:
                raw = response.read()
        except HTTPError as exc:
            raise TelegramTransportError(
                f"Telegram polling failed with status {exc.code}."
            ) from None
        except URLError:
            raise TelegramTransportError(
                "Telegram polling failed."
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
                "Telegram polling returned invalid JSON."
            ) from None

        if (
            not isinstance(decoded, dict)
            or decoded.get("ok") is not True
            or not isinstance(
                decoded.get("result"),
                list,
            )
        ):
            raise TelegramTransportError(
                "Telegram polling returned an invalid response."
            )

        return cast(
            list[dict[str, Any]],
            decoded["result"],
        )


class TelegramLongPoller:
    def __init__(
        self,
        source: TelegramUpdateSource,
    ) -> None:
        self._source = source
        self._offset = 0

    @property
    def offset(self) -> int:
        return self._offset

    def poll(
        self,
    ) -> tuple[IncomingMessage, ...]:
        updates = self._source.get_updates(
            offset=self._offset,
        )

        messages: list[IncomingMessage] = []

        for update in updates:
            update_id = update.get("update_id")

            if not isinstance(update_id, int):
                continue

            self._offset = max(
                self._offset,
                update_id + 1,
            )

            incoming = self._parse_update(
                update
            )

            if incoming is not None:
                messages.append(incoming)

        return tuple(messages)

    @staticmethod
    def _parse_update(
        update: dict[str, Any],
    ) -> IncomingMessage | None:
        message = update.get("message")

        if not isinstance(message, dict):
            return None

        chat = message.get("chat")
        sender = message.get("from")
        text = message.get("text")
        message_id = message.get("message_id")
        timestamp = message.get("date")

        if (
            not isinstance(chat, dict)
            or chat.get("type") != "private"
            or not isinstance(sender, dict)
            or not isinstance(text, str)
            or not isinstance(message_id, int)
            or not isinstance(timestamp, int)
        ):
            return None

        normalized_text = text.strip()

        if not normalized_text:
            return None

        chat_id = chat.get("id")
        sender_id = sender.get("id")

        if (
            not isinstance(chat_id, int)
            or not isinstance(sender_id, int)
        ):
            return None

        try:
            created_at = datetime.fromtimestamp(
                timestamp,
                UTC,
            )
        except (
            ValueError,
            OverflowError,
            OSError,
        ):
            return None

        return IncomingMessage(
            message_id=str(message_id),
            channel_id=str(chat_id),
            sender_id=str(sender_id),
            timestamp=created_at,
            text=normalized_text,
            metadata=(
                ("chat_type", "private"),
            ),
        )
