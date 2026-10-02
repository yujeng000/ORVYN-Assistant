"""Replay and timestamp protection for remote messages."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from channels.base.contracts import (
    ChannelKind,
    IncomingMessage,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ReplayDecision(StrEnum):
    ALLOW = "allow"
    DUPLICATE = "duplicate"
    STALE = "stale"
    FUTURE = "future"


class MessageReplayGuard:
    def __init__(
        self,
        *,
        max_age: timedelta,
        future_skew: timedelta = timedelta(seconds=30),
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if max_age <= timedelta(0):
            raise ValueError(
                "max_age must be positive."
            )

        if future_skew < timedelta(0):
            raise ValueError(
                "future_skew must not be negative."
            )

        self._max_age = max_age
        self._future_skew = future_skew
        self._clock = clock
        self._claims: dict[
            tuple[ChannelKind, str, str, str],
            datetime,
        ] = {}

    def claim(
        self,
        *,
        channel: ChannelKind,
        message: IncomingMessage,
    ) -> ReplayDecision:
        now = self._clock()

        if message.timestamp < now - self._max_age:
            return ReplayDecision.STALE

        if message.timestamp > now + self._future_skew:
            return ReplayDecision.FUTURE

        self._purge(now)

        key = (
            channel,
            message.channel_id,
            message.sender_id,
            message.message_id,
        )

        if key in self._claims:
            return ReplayDecision.DUPLICATE

        self._claims[key] = (
            message.timestamp + self._max_age
        )

        return ReplayDecision.ALLOW

    def _purge(
        self,
        now: datetime,
    ) -> None:
        expired = tuple(
            key
            for key, expires_at in self._claims.items()
            if expires_at <= now
        )

        for key in expired:
            self._claims.pop(key, None)
