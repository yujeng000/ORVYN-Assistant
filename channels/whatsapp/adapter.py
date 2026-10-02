"""Removable WhatsApp Channel adapter."""

from typing import Protocol

from channels.base.contracts import (
    ChannelKind,
    IncomingMessage,
    OutgoingMessage,
)
from channels.whatsapp.contracts import (
    WhatsAppOutboundPurpose,
)


class WhatsAppOutboundTransport(Protocol):
    """Future Cloud API transport boundary."""

    def send(
        self,
        message: OutgoingMessage,
        *,
        purpose: WhatsAppOutboundPurpose,
    ) -> None:
        ...


class WhatsAppChannel:
    """Transport adapter only; it grants no ORVYN authority."""

    def __init__(
        self,
        *,
        outbound: WhatsAppOutboundTransport,
    ) -> None:
        self._outbound = outbound

    @property
    def channel_kind(self) -> ChannelKind:
        return ChannelKind.WHATSAPP

    def receive_message(
        self,
        payload: object,
    ) -> IncomingMessage:
        if not isinstance(
            payload,
            IncomingMessage,
        ):
            raise ValueError(
                "WhatsApp adapter requires validated IncomingMessage."
            )

        return payload

    def send_message(
        self,
        message: OutgoingMessage,
    ) -> None:
        self._send(
            message,
            WhatsAppOutboundPurpose.MESSAGE,
        )

    def send_approval_request(
        self,
        message: OutgoingMessage,
    ) -> None:
        self._send(
            message,
            WhatsAppOutboundPurpose.APPROVAL,
        )

    def send_status(
        self,
        message: OutgoingMessage,
    ) -> None:
        self._send(
            message,
            WhatsAppOutboundPurpose.STATUS,
        )

    def send_error(
        self,
        message: OutgoingMessage,
    ) -> None:
        self._send(
            message,
            WhatsAppOutboundPurpose.ERROR,
        )

    def _send(
        self,
        message: OutgoingMessage,
        purpose: WhatsAppOutboundPurpose,
    ) -> None:
        self._outbound.send(
            message,
            purpose=purpose,
        )
