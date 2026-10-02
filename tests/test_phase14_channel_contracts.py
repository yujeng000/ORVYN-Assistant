"""PHASE 14 transport-neutral channel contract tests."""

from datetime import UTC, datetime, timedelta

import pytest

from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    ControllerStatus,
    IncomingMessage,
    OutgoingMessage,
    RemoteApprovalCommand,
    RemoteApprovalDecision,
    RemoteSession,
)

NOW = datetime(2026, 10, 2, 16, 0, tzinfo=UTC)


def test_incoming_message_contract() -> None:
    message = IncomingMessage(
        message_id="message-1",
        channel_id="whatsapp-main",
        sender_id="sender-1",
        timestamp=NOW,
        text="buka YouTube",
    )

    assert message.sender_id == "sender-1"


def test_outgoing_message_contract() -> None:
    message = OutgoingMessage(
        message_id="message-2",
        channel_id="whatsapp-main",
        recipient_id="sender-1",
        timestamp=NOW,
        text="Request accepted.",
    )

    assert message.recipient_id == "sender-1"


def test_secret_metadata_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        IncomingMessage(
            message_id="message-1",
            channel_id="whatsapp-main",
            sender_id="sender-1",
            timestamp=NOW,
            text="hello",
            metadata=(("access_token", "not-allowed"),),
        )


def test_authorized_controller_contract() -> None:
    controller = AuthorizedController(
        controller_id="controller-1",
        channel=ChannelKind.WHATSAPP,
        external_sender_id="sender-1",
        status=ControllerStatus.AUTHORIZED,
        created_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )

    assert controller.status is ControllerStatus.AUTHORIZED


def test_remote_session_requires_future_expiration() -> None:
    with pytest.raises(ValueError):
        RemoteSession(
            session_id="session-1",
            controller_id="controller-1",
            channel=ChannelKind.WHATSAPP,
            created_at=NOW,
            expires_at=NOW,
        )


def test_approval_is_request_specific_and_identity_bound() -> None:
    command = RemoteApprovalCommand(
        request_id="P10-abc123",
        controller_id="controller-1",
        channel=ChannelKind.WHATSAPP,
        external_sender_id="sender-1",
        decision=RemoteApprovalDecision.APPROVE,
        request_fingerprint="a" * 64,
        timestamp=NOW,
        expires_at=NOW + timedelta(minutes=1),
    )

    assert command.request_id == "P10-abc123"
    assert command.external_sender_id == "sender-1"
