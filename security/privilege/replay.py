"""Replay protection for privileged requests."""

from datetime import datetime


class PrivilegeReplayStore:
    def __init__(self) -> None:
        self._claims: dict[str, tuple[str, datetime]] = {}

    def claim(
        self,
        *,
        request_id: str,
        request_fingerprint: str,
        expires_at: datetime,
        now: datetime,
    ) -> bool:
        expired = [
            key
            for key, (_, expiry) in self._claims.items()
            if expiry <= now
        ]

        for key in expired:
            self._claims.pop(key, None)

        if request_id in self._claims:
            return False

        self._claims[request_id] = (
            request_fingerprint,
            expires_at,
        )

        return True
