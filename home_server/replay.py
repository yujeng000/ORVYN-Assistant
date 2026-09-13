"""Replay protection for remote Agent requests."""

from datetime import datetime
from typing import Protocol


class ReplayStore(Protocol):
    def claim(
        self,
        request_id: str,
        *,
        expires_at: datetime,
        now: datetime,
    ) -> bool:
        ...


class InMemoryReplayStore:
    def __init__(self) -> None:
        self._used: dict[str, datetime] = {}

    def claim(
        self,
        request_id: str,
        *,
        expires_at: datetime,
        now: datetime,
    ) -> bool:
        expired = [
            stored_request_id
            for stored_request_id, expiry
            in self._used.items()
            if expiry <= now
        ]

        for stored_request_id in expired:
            self._used.pop(stored_request_id, None)

        if request_id in self._used:
            return False

        self._used[request_id] = expires_at
        return True
