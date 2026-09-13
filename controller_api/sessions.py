"""Bounded and revocable API session management."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from uuid import uuid4

from controller_api.auth import (
    ClientAuthenticator,
    ClientCredential,
    ClientRecord,
    ClientRegistry,
    ClientStatus,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_session_id() -> str:
    return uuid4().hex


class SessionStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class SessionRecord:
    session_id: str
    client_id: str
    created_at: datetime
    expires_at: datetime
    status: SessionStatus

    def __post_init__(self) -> None:
        if not self.session_id.strip():
            raise ValueError("session_id must not be empty.")
        if not self.client_id.strip():
            raise ValueError("client_id must not be empty.")


@dataclass(frozen=True, slots=True)
class SessionOpenResult:
    authenticated: bool
    reason: str
    session: SessionRecord | None = None


class SessionManager:
    def __init__(
        self,
        *,
        clients: ClientRegistry,
        authenticator: ClientAuthenticator,
        lifetime: timedelta,
        clock: Callable[[], datetime] = _utc_now,
        id_factory: Callable[[], str] = _new_session_id,
    ) -> None:
        if lifetime <= timedelta(0):
            raise ValueError("session lifetime must be positive.")

        self._clients = clients
        self._authenticator = authenticator
        self._lifetime = lifetime
        self._clock = clock
        self._id_factory = id_factory
        self._sessions: dict[str, SessionRecord] = {}

    def open(
        self,
        *,
        client_id: str,
        credential: ClientCredential,
    ) -> SessionOpenResult:
        client = self._clients.get(client_id)

        if client is None:
            return SessionOpenResult(False, "Unknown client.")

        if client.status is not ClientStatus.AUTHORIZED:
            return SessionOpenResult(False, "Client is revoked.")

        if credential.credential_id != client.credential_id:
            return SessionOpenResult(False, "Authentication failed.")

        try:
            result = self._authenticator.authenticate(
                client,
                credential,
            )
        except Exception:
            return SessionOpenResult(
                False,
                "Authentication failed closed.",
            )

        if not result.authenticated:
            return SessionOpenResult(False, "Authentication failed.")

        now = self._clock()

        session = SessionRecord(
            session_id=self._id_factory(),
            client_id=client.client_id,
            created_at=now,
            expires_at=now + self._lifetime,
            status=SessionStatus.ACTIVE,
        )

        self._sessions[session.session_id] = session

        return SessionOpenResult(
            True,
            "Authentication succeeded.",
            session,
        )

    def validate(
        self,
        *,
        session_id: str,
        client_id: str,
    ) -> ClientRecord | None:
        session = self._sessions.get(session_id)

        if session is None:
            return None

        if session.status is not SessionStatus.ACTIVE:
            return None

        if session.client_id != client_id:
            return None

        if session.expires_at <= self._clock():
            return None

        client = self._clients.get(client_id)

        if client is None:
            return None

        if client.status is not ClientStatus.AUTHORIZED:
            return None

        return client

    def revoke(self, session_id: str) -> bool:
        session = self._sessions.get(session_id)

        if session is None:
            return False

        self._sessions[session_id] = replace(
            session,
            status=SessionStatus.REVOKED,
        )

        return True
