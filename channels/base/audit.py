"""Metadata-only remote-channel audit."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from channels.base.contracts import ChannelKind


class ChannelAuditEventType(StrEnum):
    RECEIVED = "received"
    DENIED = "denied"
    ACCEPTED = "accepted"
    RATE_LIMITED = "rate_limited"
    REPLAY_DENIED = "replay_denied"
    RESULT = "result"
    OUTBOUND_BLOCKED = "outbound_blocked"


@dataclass(frozen=True, slots=True)
class ChannelAuditEvent:
    timestamp: datetime
    event_type: ChannelAuditEventType
    channel: ChannelKind
    channel_id: str
    message_id: str
    controller_id: str | None
    request_id: str | None
    reason_code: str | None = None

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError(
                "channel audit timestamp must be timezone-aware."
            )


class ChannelAuditSink(Protocol):
    def record(
        self,
        event: ChannelAuditEvent,
    ) -> None:
        ...


class InMemoryChannelAuditSink:
    def __init__(self) -> None:
        self._events: list[ChannelAuditEvent] = []

    def record(
        self,
        event: ChannelAuditEvent,
    ) -> None:
        self._events.append(event)

    def events(self) -> tuple[ChannelAuditEvent, ...]:
        return tuple(self._events)
