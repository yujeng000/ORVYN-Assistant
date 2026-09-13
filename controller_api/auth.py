"""Replaceable controller-client authentication boundary."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from interfaces.security import PermissionLevel


class ClientStatus(StrEnum):
    AUTHORIZED = "authorized"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class ClientRecord:
    client_id: str
    credential_id: str
    permission_level: PermissionLevel
    status: ClientStatus = ClientStatus.AUTHORIZED

    def __post_init__(self) -> None:
        if not self.client_id.strip():
            raise ValueError("client_id must not be empty.")
        if not self.credential_id.strip():
            raise ValueError("credential_id must not be empty.")


@dataclass(frozen=True, slots=True)
class ClientCredential:
    """Opaque credential input.

    The proof must never be written to audit logs.
    """

    credential_id: str
    proof: str

    def __post_init__(self) -> None:
        if not self.credential_id.strip():
            raise ValueError("credential_id must not be empty.")
        if not self.proof:
            raise ValueError("credential proof must not be empty.")


@dataclass(frozen=True, slots=True)
class AuthenticationResult:
    authenticated: bool
    reason: str


class ClientAuthenticator(Protocol):
    def authenticate(
        self,
        client: ClientRecord,
        credential: ClientCredential,
    ) -> AuthenticationResult:
        ...


class ClientRegistry:
    def __init__(self) -> None:
        self._clients: dict[str, ClientRecord] = {}

    def register(self, client: ClientRecord) -> None:
        if client.client_id in self._clients:
            raise ValueError("client_id already registered.")
        self._clients[client.client_id] = client

    def get(self, client_id: str) -> ClientRecord | None:
        return self._clients.get(client_id)

    def revoke(self, client_id: str) -> None:
        existing = self._clients.get(client_id)

        if existing is None:
            raise KeyError("unknown client.")

        self._clients[client_id] = ClientRecord(
            client_id=existing.client_id,
            credential_id=existing.credential_id,
            permission_level=existing.permission_level,
            status=ClientStatus.REVOKED,
        )
