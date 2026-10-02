"""Typed transport-neutral remote chat contracts."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from interfaces.security import PermissionLevel


class ChannelKind(StrEnum):
    APK = "apk"
    WHATSAPP = "whatsapp"
    TELEGRAM = "telegram"
    FUTURE = "future"


class ControllerStatus(StrEnum):
    PENDING = "pending"
    AUTHORIZED = "authorized"
    REVOKED = "revoked"
    BLOCKED = "blocked"


class RemoteSessionStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"


class RemoteApprovalDecision(StrEnum):
    APPROVE = "approve"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class IncomingMessage:
    message_id: str
    channel_id: str
    sender_id: str
    timestamp: datetime
    text: str
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        for name, value in (
            ("message_id", self.message_id),
            ("channel_id", self.channel_id),
            ("sender_id", self.sender_id),
            ("text", self.text),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.timestamp.tzinfo is None:
            raise ValueError(
                "incoming message timestamp must be timezone-aware."
            )

        _validate_metadata(self.metadata)


@dataclass(frozen=True, slots=True)
class OutgoingMessage:
    message_id: str
    channel_id: str
    recipient_id: str
    text: str
    timestamp: datetime
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        for name, value in (
            ("message_id", self.message_id),
            ("channel_id", self.channel_id),
            ("recipient_id", self.recipient_id),
            ("text", self.text),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.timestamp.tzinfo is None:
            raise ValueError(
                "outgoing message timestamp must be timezone-aware."
            )

        _validate_metadata(self.metadata)


@dataclass(frozen=True, slots=True)
class AuthorizedController:
    controller_id: str
    channel: ChannelKind
    external_sender_id: str
    status: ControllerStatus
    created_at: datetime
    expires_at: datetime | None = None
    permission_level: PermissionLevel = PermissionLevel.BASIC

    def __post_init__(self) -> None:
        for name, value in (
            ("controller_id", self.controller_id),
            ("external_sender_id", self.external_sender_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "controller created_at must be timezone-aware."
            )

        if self.expires_at is not None:
            if self.expires_at.tzinfo is None:
                raise ValueError(
                    "controller expires_at must be timezone-aware."
                )

            if self.expires_at <= self.created_at:
                raise ValueError(
                    "controller expiration must follow creation."
                )


@dataclass(frozen=True, slots=True)
class RemoteSession:
    session_id: str
    controller_id: str
    channel: ChannelKind
    created_at: datetime
    expires_at: datetime
    status: RemoteSessionStatus = RemoteSessionStatus.ACTIVE

    def __post_init__(self) -> None:
        for name, value in (
            ("session_id", self.session_id),
            ("controller_id", self.controller_id),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "remote session created_at must be timezone-aware."
            )

        if self.expires_at.tzinfo is None:
            raise ValueError(
                "remote session expires_at must be timezone-aware."
            )

        if self.expires_at <= self.created_at:
            raise ValueError(
                "remote session expiration must follow creation."
            )


@dataclass(frozen=True, slots=True)
class RemoteApprovalCommand:
    request_id: str
    controller_id: str
    channel: ChannelKind
    external_sender_id: str
    decision: RemoteApprovalDecision
    request_fingerprint: str
    timestamp: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        for name, value in (
            ("request_id", self.request_id),
            ("controller_id", self.controller_id),
            ("external_sender_id", self.external_sender_id),
            ("request_fingerprint", self.request_fingerprint),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.timestamp.tzinfo is None:
            raise ValueError(
                "approval timestamp must be timezone-aware."
            )

        if self.expires_at.tzinfo is None:
            raise ValueError(
                "approval expires_at must be timezone-aware."
            )

        if self.expires_at <= self.timestamp:
            raise ValueError(
                "approval expiration must follow timestamp."
            )


class RemoteChatChannel(Protocol):
    """Transport only. This interface grants no ORVYN authority."""

    @property
    def channel_kind(self) -> ChannelKind:
        ...

    def receive_message(
        self,
        payload: object,
    ) -> IncomingMessage:
        ...

    def send_message(
        self,
        message: OutgoingMessage,
    ) -> None:
        ...

    def send_approval_request(
        self,
        message: OutgoingMessage,
    ) -> None:
        ...

    def send_status(
        self,
        message: OutgoingMessage,
    ) -> None:
        ...

    def send_error(
        self,
        message: OutgoingMessage,
    ) -> None:
        ...


def _validate_metadata(
    metadata: tuple[tuple[str, str], ...],
) -> None:
    keys = tuple(key for key, _ in metadata)

    if len(keys) != len(set(keys)):
        raise ValueError(
            "channel metadata keys must be unique."
        )

    forbidden = (
        "password",
        "secret",
        "api_key",
        "apikey",
        "token",
        "private_key",
        "credential",
    )

    for key, value in metadata:
        if (
            not key
            or key != key.strip()
            or value != value.strip()
        ):
            raise ValueError(
                "channel metadata must be normalized."
            )

        normalized = key.lower()

        if any(item in normalized for item in forbidden):
            raise ValueError(
                "secret-bearing channel metadata is forbidden."
            )
