"""Wire contracts for the ALCYONE APK backend (Subfase 2A).

This module defines the versioned JSON protocol between the dedicated
ALCYONE APK and the local home/laptop server.  It deliberately contains
no transport, storage, or provider logic.

Security notes:
- Pairing codes and tokens are bearer secrets.  They only ever travel
  over the pinned HTTPS connection (or, for the pairing code, through
  the QR/manual payload shown on the owner's own host) and are stored
  server-side exclusively as hashes.
- Fresh user-presence (biometric/PIN) is asserted by the APK after a
  local unlock.  The server cannot verify the biometric itself; it
  verifies device/session/scope, the approval fingerprint, a
  single-use server nonce, and that the asserted presence is fresh.
  This client assertion is an accepted residual of protocol 1.0 and
  is surfaced in approval API responses
  (``fresh_presence_asserted_by_client``).
- The local admin CLI (scripts/alcyone-server) ships with the source
  checkout only; the wheel does not install it.  That is a known
  residual until a packaged entry point is approved.
"""

import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from core.version import __version__ as SERVER_VERSION
from interfaces.security import (
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)

PROTOCOL_VERSION = "1.0"

MAX_BODY_BYTES = 65_536
MAX_RESPONSE_BYTES = 262_144
MAX_CHAT_CHARS = 8_000
MAX_DEVICE_NAME_CHARS = 80
MAX_REQUEST_ID_CHARS = 128

__all__ = [
    "DEFAULT_SCOPES",
    "SCOPE_PRESETS",
    "MAX_BODY_BYTES",
    "MAX_CHAT_CHARS",
    "MAX_DEVICE_NAME_CHARS",
    "MAX_REQUEST_ID_CHARS",
    "MAX_RESPONSE_BYTES",
    "PROTOCOL_VERSION",
    "SERVER_VERSION",
    "ApkApiError",
    "ApkErrorCode",
    "ApkScope",
    "ApprovalDecisionKind",
    "AuthenticatedPrincipal",
    "DeviceRecord",
    "DeviceStatus",
    "FreshPresence",
    "FreshPresenceMethod",
    "PairingOffer",
    "TokenPair",
]


class ApkScope(StrEnum):
    """Capability scopes granted to a paired APK device."""

    STATUS_READ = "status.read"
    CHAT = "chat"
    APPROVAL_READ = "approval.read"
    APPROVAL_DECIDE = "approval.decide"
    SESSION_LOGOUT = "session.logout"


DEFAULT_SCOPES: tuple[ApkScope, ...] = (
    ApkScope.STATUS_READ,
    ApkScope.CHAT,
    ApkScope.APPROVAL_READ,
    ApkScope.APPROVAL_DECIDE,
    ApkScope.SESSION_LOGOUT,
)

# Least-privilege pairing presets for the local CLI.  "full" is the
# historical default; "chat" cannot read or decide approvals, and
# "status" is read-only status plus logout.
SCOPE_PRESETS: dict[str, tuple[ApkScope, ...]] = {
    "status": (ApkScope.STATUS_READ, ApkScope.SESSION_LOGOUT),
    "chat": (
        ApkScope.STATUS_READ,
        ApkScope.CHAT,
        ApkScope.SESSION_LOGOUT,
    ),
    "approval": (
        ApkScope.STATUS_READ,
        ApkScope.APPROVAL_READ,
        ApkScope.APPROVAL_DECIDE,
        ApkScope.SESSION_LOGOUT,
    ),
    "full": DEFAULT_SCOPES,
}


class DeviceStatus(StrEnum):
    AUTHORIZED = "authorized"
    REVOKED = "revoked"


class ApprovalDecisionKind(StrEnum):
    ALLOW_ONCE = "allow_once"
    DENY = "deny"
    REVOKE = "revoke"


class FreshPresenceMethod(StrEnum):
    """Local unlock methods the APK may assert for sensitive actions."""

    BIOMETRIC = "biometric"
    PIN = "pin"
    DEVICE_CREDENTIAL = "device_credential"


class ApkErrorCode(StrEnum):
    INVALID_REQUEST = "INVALID_REQUEST"
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"
    REPLAY_DETECTED = "REPLAY_DETECTED"
    RATE_LIMITED = "RATE_LIMITED"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    UNSUPPORTED_MEDIA_TYPE = "UNSUPPORTED_MEDIA_TYPE"
    PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
    PROVIDER_ERROR = "PROVIDER_ERROR"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class ApkApiError(Exception):
    """Safe, client-visible API error.  Messages never contain secrets."""

    def __init__(
        self,
        *,
        status: int,
        code: ApkErrorCode,
        message: str,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class DeviceRecord:
    device_id: str
    name: str
    scopes: tuple[ApkScope, ...]
    status: DeviceStatus
    app_version: str
    protocol_version: str
    created_at: datetime
    last_seen_at: datetime | None
    revoked_at: datetime | None

    def has_scope(self, scope: ApkScope) -> bool:
        return scope in self.scopes


@dataclass(frozen=True, slots=True)
class TokenPair:
    """Freshly issued tokens.  Plaintext exists only in this object."""

    device_id: str
    family_id: str
    scopes: tuple[ApkScope, ...]
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    access_expires_at: datetime = field(repr=False)
    refresh_expires_at: datetime = field(repr=False)

    def to_wire(self) -> dict[str, object]:
        return {
            "device_id": self.device_id,
            "scopes": [scope.value for scope in self.scopes],
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "access_expires_at": self.access_expires_at.isoformat(),
            "refresh_expires_at": self.refresh_expires_at.isoformat(),
            "token_type": "Bearer",
        }


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    """Server-verified device session principal.

    ``token_hash`` is the stored hash of the presented access token.
    It is safe to use as an internal session identifier because
    presenting the hash itself does not authenticate (the server
    hashes whatever is presented before lookup).
    """

    device_id: str
    family_id: str
    scopes: tuple[ApkScope, ...]
    token_hash: str = field(repr=False)
    access_expires_at: datetime = field(repr=False)

    @property
    def principal_id(self) -> str:
        return f"apk-device:{self.device_id}"

    @property
    def permission_level(self) -> PermissionLevel:
        if ApkScope.APPROVAL_DECIDE in self.scopes:
            return PermissionLevel.ADMIN
        return PermissionLevel.BASIC

    @property
    def identity(self) -> RequestIdentity:
        return RequestIdentity(
            principal_id=self.principal_id,
            identity_type=IdentityType.USER,
            permission_level=self.permission_level,
        )

    def has_scope(self, scope: ApkScope) -> bool:
        return scope in self.scopes


@dataclass(frozen=True, slots=True)
class FreshPresence:
    method: FreshPresenceMethod
    authenticated_at: datetime

    def __post_init__(self) -> None:
        if self.authenticated_at.tzinfo is None:
            raise ValueError(
                "fresh presence timestamp must be timezone-aware."
            )


@dataclass(frozen=True, slots=True)
class PairingOffer:
    """Locally displayed pairing material (QR payload + manual entry).

    The pairing code inside is a single-use secret with a lifetime of
    at most five minutes.  It is shown only on the owner's host and
    must never be written to logs or audit events.
    """

    server_id: str
    server_url: str
    certificate_fingerprint_sha256: str
    pairing_code: str = field(repr=False)
    expires_at: datetime = field(repr=False)
    protocol_version: str = PROTOCOL_VERSION

    def qr_payload(self) -> str:
        """Return the compact JSON payload encoded into the QR code."""

        return json.dumps(
            {
                "type": "alcyone-pairing",
                "protocol_version": self.protocol_version,
                "server_id": self.server_id,
                "server_url": self.server_url,
                "certificate_fingerprint_sha256": (
                    self.certificate_fingerprint_sha256
                ),
                "pairing_code": self.pairing_code,
                "expires_at": self.expires_at.isoformat(),
            },
            separators=(",", ":"),
            sort_keys=True,
        )

    def manual_fields(self) -> dict[str, str]:
        """Fields for manual entry when QR scanning is unavailable."""

        return {
            "server_url": self.server_url,
            "pairing_code": self.pairing_code,
            "certificate_fingerprint_sha256": (
                self.certificate_fingerprint_sha256
            ),
            "expires_at": self.expires_at.isoformat(),
        }
