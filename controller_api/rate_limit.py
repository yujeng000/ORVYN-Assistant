"""Deterministic fixed-window rate limiting."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class RateLimitConfig:
    max_requests: int
    window: timedelta

    def __post_init__(self) -> None:
        if self.max_requests <= 0:
            raise ValueError("max_requests must be positive.")
        if self.window <= timedelta(0):
            raise ValueError("rate-limit window must be positive.")


class FixedWindowRateLimiter:
    def __init__(
        self,
        config: RateLimitConfig,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._config = config
        self._clock = clock
        self._events: dict[str, list[datetime]] = {}

    def allow(self, key: str) -> bool:
        now = self._clock()
        cutoff = now - self._config.window

        events = [
            event
            for event in self._events.get(key, [])
            if event > cutoff
        ]

        if len(events) >= self._config.max_requests:
            self._events[key] = events
            return False

        events.append(now)
        self._events[key] = events
        return True
