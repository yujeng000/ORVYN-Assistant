"""Bounded remote-channel sessions."""

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    RemoteSession,
    RemoteSessionStatus,
)
from channels.base.identity import ControllerRegistry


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
        self._sessions: dict[
            str,
            RemoteSession,
        ] = {}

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

        session = RemoteSession(
            session_id=self._id_factory(),
            controller_id=controller.controller_id,
            channel=controller.channel,
            created_at=now,
            expires_at=now + self._lifetime,
        )

        self._sessions[session.session_id] = session

        return session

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
