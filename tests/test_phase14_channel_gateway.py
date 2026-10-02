"""PHASE 14 channel identity/session/gateway security tests."""

from datetime import UTC, datetime, timedelta

from channels.base.audit import (
    InMemoryChannelAuditSink,
)
from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    ControllerStatus,
    IncomingMessage,
)
from channels.base.gateway import (
    ChannelGateway,
    ChannelGatewayStatus,
)
from channels.base.identity import ControllerRegistry
from channels.base.replay import MessageReplayGuard
from channels.base.safety import ChannelOutputFilter
from channels.base.sessions import RemoteSessionManager
from interfaces.master_ai import (
    MasterAIResult,
    MasterAIStatus,
)
from interfaces.security import PermissionLevel

NOW = datetime(2026, 10, 2, 19, 0, tzinfo=UTC)


class AllowLimiter:
    def allow(self, key: str) -> bool:
        return True


class DenyLimiter:
    def allow(self, key: str) -> bool:
        return False


class MasterAIStub:
    def __init__(
        self,
        text: str = "safe response",
    ) -> None:
        self.text = text
        self.requests = []

    def execute(self, request):
        self.requests.append(request)

        return MasterAIResult(
            request_id=request.request_id,
            plan_id="plan-1",
            status=MasterAIStatus.COMPLETED,
            text=self.text,
            created_at=request.created_at,
            completed_at=NOW + timedelta(seconds=1),
        )


def _controller(
    *,
    status=ControllerStatus.AUTHORIZED,
    expires_at=None,
):
    return AuthorizedController(
        controller_id="controller-1",
        channel=ChannelKind.WHATSAPP,
        external_sender_id="sender-1",
        status=status,
        created_at=NOW - timedelta(minutes=1),
        expires_at=expires_at,
        permission_level=PermissionLevel.BASIC,
    )


def _message(
    *,
    message_id="message-1",
    sender_id="sender-1",
    text="hello",
    timestamp=NOW,
):
    return IncomingMessage(
        message_id=message_id,
        channel_id="whatsapp-main",
        sender_id=sender_id,
        timestamp=timestamp,
        text=text,
    )


def _setup(
    *,
    controller=None,
    limiter=None,
    master=None,
    clock=lambda: NOW,
    max_chars=1000,
):
    controllers = ControllerRegistry()

    if controller is not False:
        controllers.register(
            controller or _controller()
        )

    sessions = RemoteSessionManager(
        controllers=controllers,
        lifetime=timedelta(minutes=10),
        clock=clock,
        id_factory=lambda: "session-1",
    )

    session = None

    if controller is not False:
        registered = controllers.get(
            "controller-1"
        )

        if registered is not None:
            session = sessions.open(registered)

    audit = InMemoryChannelAuditSink()
    master_ai = master or MasterAIStub()

    gateway = ChannelGateway(
        channel=ChannelKind.WHATSAPP,
        controllers=controllers,
        sessions=sessions,
        replay=MessageReplayGuard(
            max_age=timedelta(minutes=5),
            clock=clock,
        ),
        rate_limiter=limiter or AllowLimiter(),
        master_ai=master_ai,
        audit=audit,
        output_filter=ChannelOutputFilter(),
        max_message_chars=max_chars,
        request_ttl=timedelta(seconds=30),
        clock=clock,
        id_factory=lambda: "master-request-1",
    )

    return (
        gateway,
        controllers,
        sessions,
        session,
        audit,
        master_ai,
    )


def test_authorized_sender_with_active_session_reaches_master_ai():
    gateway, _, _, session, _, master = _setup()

    assert session is not None

    result = gateway.handle(
        _message(),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.ACCEPTED
    assert result.text == "safe response"
    assert len(master.requests) == 1
    assert master.requests[0].controller_id == "controller-1"


def test_unknown_sender_is_denied():
    gateway, _, _, session, _, master = _setup()

    assert session is not None

    result = gateway.handle(
        _message(sender_id="unknown"),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.DENIED
    assert result.error_code == "CONTROLLER_DENIED"
    assert master.requests == []


def test_revoked_sender_is_denied():
    gateway, controllers, _, session, _, master = _setup()

    assert session is not None

    controllers.set_status(
        "controller-1",
        ControllerStatus.REVOKED,
    )

    result = gateway.handle(
        _message(),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.DENIED
    assert master.requests == []


def test_blocked_sender_is_denied():
    gateway, controllers, _, session, _, master = _setup()

    assert session is not None

    controllers.set_status(
        "controller-1",
        ControllerStatus.BLOCKED,
    )

    result = gateway.handle(
        _message(),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.DENIED
    assert master.requests == []


def test_expired_controller_is_denied():
    gateway, _, _, _, _, master = _setup(
        controller=_controller(
            expires_at=NOW - timedelta(seconds=1),
        )
    )

    result = gateway.handle(
        _message(),
        session_id="session-1",
    )

    assert result.status is ChannelGatewayStatus.DENIED
    assert master.requests == []


def test_revoked_session_is_denied():
    gateway, _, sessions, session, _, master = _setup()

    assert session is not None

    sessions.revoke(session.session_id)

    result = gateway.handle(
        _message(),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.DENIED
    assert result.error_code == "SESSION_DENIED"
    assert master.requests == []


def test_duplicate_message_is_denied():
    gateway, _, _, session, _, master = _setup()

    assert session is not None

    first = gateway.handle(
        _message(),
        session_id=session.session_id,
    )
    second = gateway.handle(
        _message(),
        session_id=session.session_id,
    )

    assert first.status is ChannelGatewayStatus.ACCEPTED
    assert second.status is ChannelGatewayStatus.DENIED
    assert second.error_code == "REPLAY_DUPLICATE"
    assert len(master.requests) == 1


def test_stale_message_is_denied():
    gateway, _, _, session, _, master = _setup()

    assert session is not None

    result = gateway.handle(
        _message(
            timestamp=NOW - timedelta(minutes=6),
        ),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.DENIED
    assert result.error_code == "REPLAY_STALE"
    assert master.requests == []


def test_future_message_is_denied():
    gateway, _, _, session, _, master = _setup()

    assert session is not None

    result = gateway.handle(
        _message(
            timestamp=NOW + timedelta(minutes=1),
        ),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.DENIED
    assert result.error_code == "REPLAY_FUTURE"
    assert master.requests == []


def test_rate_limit_rejects_before_master_ai():
    gateway, _, _, session, _, master = _setup(
        limiter=DenyLimiter(),
    )

    assert session is not None

    result = gateway.handle(
        _message(),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.RATE_LIMITED
    assert result.error_code == "RATE_LIMITED"
    assert master.requests == []


def test_message_size_is_bounded():
    gateway, _, _, session, _, master = _setup(
        max_chars=10,
    )

    assert session is not None

    result = gateway.handle(
        _message(text="x" * 11),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.DENIED
    assert result.error_code == "MESSAGE_TOO_LARGE"
    assert master.requests == []


def test_secret_output_is_blocked():
    master = MasterAIStub(
        text="api_key=DO_NOT_SEND_TO_CHANNEL"
    )

    gateway, _, _, session, audit, _ = _setup(
        master=master,
    )

    assert session is not None

    result = gateway.handle(
        _message(),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.ERROR
    assert result.text is None
    assert result.error_code == "OUTBOUND_BLOCKED"
    assert "DO_NOT_SEND_TO_CHANNEL" not in repr(
        audit.events()
    )


def test_audit_does_not_store_message_text():
    gateway, _, _, session, audit, _ = _setup()

    assert session is not None

    sensitive_chat = "private conversation content"

    result = gateway.handle(
        _message(text=sensitive_chat),
        session_id=session.session_id,
    )

    assert result.status is ChannelGatewayStatus.ACCEPTED
    assert sensitive_chat not in repr(audit.events())
