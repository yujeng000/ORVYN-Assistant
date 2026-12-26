"""Bounded remote-channel sessions."""

import threading
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from functools import wraps
from typing import Any, TypeVar
from uuid import uuid4

from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    RemoteSession,
    RemoteSessionStatus,
)
from channels.base.identity import ControllerRegistry

_F = TypeVar("_F", bound=Callable[..., Any])


def _locked[F: Callable[..., Any]](method: F) -> F:
    """Serialize session-manager access (multi-threaded server).

    The lock is re-entrant and registry calls made while holding it
    take the registry's own lock; lock order is always
    sessions -> registry, never the reverse.
    """

    @wraps(method)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper  # type: ignore[return-value]

def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_session_id() -> str:
    return uuid4().hex


class RemoteSessionManager:
    def __init__(
        self,
        *,
        controllers: ControllerRegistry,
        lifetime: timedelta,
        clock: Callable[[], datetime] = _utc_now,
        id_factory: Callable[[], str] = _new_session_id,
    ) -> None:
        if lifetime <= timedelta(0):
            raise ValueError(
                "remote session lifetime must be positive."
            )

        self._controllers = controllers
        self._lifetime = lifetime
        self._clock = clock
        self._id_factory = id_factory
        self._lock = threading.RLock()
        self._sessions: dict[
            str,
            RemoteSession,
        ] = {}
        self._max_sessions = 4096

    def _purge_inactive(self, now: datetime) -> bool:
        """Drop expired/revoked sessions; False when still full."""

        inactive = [
            session_id
            for session_id, session in self._sessions.items()
            if session.status is not RemoteSessionStatus.ACTIVE
            or session.expires_at <= now
        ]
        for session_id in inactive:
            self._sessions.pop(session_id, None)
        return len(self._sessions) < self._max_sessions

    @_locked
    def open(
        self,
        controller: AuthorizedController,
    ) -> RemoteSession | None:
        now = self._clock()

        resolved = self._controllers.authorize_sender(
            channel=controller.channel,
            external_sender_id=(
                controller.external_sender_id
            ),
            now=now,
        )

        if resolved is None:
            return None

        if resolved.controller_id != controller.controller_id:
            return None

        if not self._purge_inactive(now):
            return None
        session = RemoteSession(
            session_id=self._id_factory(),
            controller_id=controller.controller_id,
            channel=controller.channel,
            created_at=now,
            expires_at=now + self._lifetime,
        )

        self._sessions[session.session_id] = session

        return session

    @_locked
    def validate(
        self,
        *,
        session_id: str,
        controller_id: str,
        channel: ChannelKind,
    ) -> RemoteSession | None:
        session = self._sessions.get(session_id)

        if session is None:
            return None

        if session.status is not RemoteSessionStatus.ACTIVE:
            return None

        if session.controller_id != controller_id:
            return None

        if session.channel is not channel:
            return None

        now = self._clock()

        if session.expires_at <= now:
            return None

        controller = self._controllers.get(
            controller_id
        )

        if controller is None:
            return None

        authorized = self._controllers.authorize_sender(
            channel=controller.channel,
            external_sender_id=(
                controller.external_sender_id
            ),
            now=now,
        )

        if authorized is None:
            return None

        return session

    @_locked
    def register_existing(
        self,
        session: RemoteSession,
    ) -> RemoteSession | None:
        """Synchronize a session verified by a persistent store.

        The caller must already have authenticated the session (for
        the APK backend, a verified access token bound to the device
        and session family).  The controller must still be authorized
        in the registry and the session must not be expired.
        """

        now = self._clock()

        if session.status is not RemoteSessionStatus.ACTIVE:
            return None

        if session.expires_at <= now:
            return None

        controller = self._controllers.get(session.controller_id)

        if controller is None:
            return None

        if controller.channel is not session.channel:
            return None

        authorized = self._controllers.authorize_sender(
            channel=controller.channel,
            external_sender_id=controller.external_sender_id,
            now=now,
        )

        if authorized is None:
            return None

        if session.session_id not in self._sessions and not (
            self._purge_inactive(now)
        ):
            return None
        self._sessions[session.session_id] = session

        return session

    @_locked
    def revoke_controller(
        self,
        controller_id: str,
    ) -> int:
        revoked = 0

        for session_id, session in tuple(self._sessions.items()):
            if session.controller_id != controller_id:
                continue
            if session.status is not RemoteSessionStatus.ACTIVE:
                continue
            self._sessions[session_id] = replace(
                session,
                status=RemoteSessionStatus.REVOKED,
            )
            revoked += 1

        return revoked

    @_locked
    def revoke(
        self,
        session_id: str,
    ) -> bool:
        session = self._sessions.get(session_id)

        if session is None:
            return False

        self._sessions[session_id] = replace(
            session,
            status=RemoteSessionStatus.REVOKED,
        )

        return True
