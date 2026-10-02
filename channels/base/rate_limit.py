"""Bounded per-channel/per-sender fixed-window rate limiting."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(slots=True)
class _Window:
    started_at: datetime
    count: int


class FixedWindowChannelRateLimiter:
    def __init__(
        self,
        *,
        limit: int,
        window: timedelta,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if limit <= 0:
            raise ValueError(
                "channel rate limit must be positive."
            )

        if window <= timedelta(0):
            raise ValueError(
                "channel rate limit window must be positive."
            )

        self._limit = limit
        self._window = window
        self._clock = clock
        self._windows: dict[str, _Window] = {}

    def allow(
        self,
        key: str,
    ) -> bool:
        if not key.strip():
            return False

        now = self._clock()
        current = self._windows.get(key)

        if (
            current is None
            or now >= current.started_at + self._window
        ):
            self._windows[key] = _Window(
                started_at=now,
                count=1,
            )
            return True

        if current.count >= self._limit:
            return False

        current.count += 1
        return True
