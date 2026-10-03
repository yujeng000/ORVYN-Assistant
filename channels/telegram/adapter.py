"""Removable Telegram channel adapter."""

from typing import Protocol

from channels.base.contracts import (
    ChannelKind,
    IncomingMessage,
    OutgoingMessage,
)


class TelegramOutboundTransport(Protocol):
    def send(
        self,
        message: OutgoingMessage,
    ) -> None:
        ...


class TelegramChannel:
    """Transport only; grants no execution authority."""

    def __init__(
        self,
        *,
        outbound: TelegramOutboundTransport,
    ) -> None:
        self._outbound = outbound

    @property
    def channel_kind(self) -> ChannelKind:
        return ChannelKind.TELEGRAM

    def receive_message(
        self,
        payload: object,
    ) -> IncomingMessage:
        if not isinstance(
            payload,
            IncomingMessage,
        ):
            raise ValueError(
                "Telegram requires validated IncomingMessage."
            )

        return payload

    def send_message(
        self,
        message: OutgoingMessage,
    ) -> None:
        self._outbound.send(message)

    def send_approval_request(
        self,
        message: OutgoingMessage,
    ) -> None:
        self._outbound.send(message)

    def send_status(
        self,
        message: OutgoingMessage,
    ) -> None:
        self._outbound.send(message)

    def send_error(
        self,
        message: OutgoingMessage,
    ) -> None:
        self._outbound.send(message)
