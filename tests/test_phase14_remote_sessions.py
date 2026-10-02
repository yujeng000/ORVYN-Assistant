"""PHASE 14 remote controller session tests."""

from datetime import UTC, datetime, timedelta

from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    ControllerStatus,
)
from channels.base.identity import ControllerRegistry
from channels.base.sessions import RemoteSessionManager

NOW = datetime(2026, 10, 2, 19, 0, tzinfo=UTC)


def _controller():
    return AuthorizedController(
        controller_id="controller-1",
        channel=ChannelKind.WHATSAPP,
        external_sender_id="sender-1",
        status=ControllerStatus.AUTHORIZED,
        created_at=NOW,
    )


def test_authorized_controller_can_open_session():
    registry = ControllerRegistry()
    controller = _controller()
    registry.register(controller)

    sessions = RemoteSessionManager(
        controllers=registry,
        lifetime=timedelta(minutes=5),
        clock=lambda: NOW,
        id_factory=lambda: "session-1",
    )

    session = sessions.open(controller)

    assert session is not None
    assert session.controller_id == "controller-1"

    assert sessions.validate(
        session_id=session.session_id,
        controller_id="controller-1",
        channel=ChannelKind.WHATSAPP,
    ) is not None


def test_revoked_controller_invalidates_existing_session():
    registry = ControllerRegistry()
    controller = _controller()
    registry.register(controller)

    sessions = RemoteSessionManager(
        controllers=registry,
        lifetime=timedelta(minutes=5),
        clock=lambda: NOW,
        id_factory=lambda: "session-1",
    )

    session = sessions.open(controller)

    assert session is not None

    registry.set_status(
        "controller-1",
        ControllerStatus.REVOKED,
    )

    assert sessions.validate(
        session_id=session.session_id,
        controller_id="controller-1",
        channel=ChannelKind.WHATSAPP,
    ) is None
