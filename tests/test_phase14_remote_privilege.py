"""PHASE 14 remote privileged approval integration tests."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from agents.capabilities import CapabilityRisk
from channels.base.approvals import (
    RemoteApprovalBinding,
    RemoteApprovalBindingStore,
)
from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    ControllerStatus,
    RemoteApprovalDecision,
)
from channels.base.identity import ControllerRegistry
from channels.base.privilege import (
    RemotePrivilegeApprovalService,
    RemotePrivilegeApprovalStatus,
)
from channels.base.sessions import RemoteSessionManager
from channels.whatsapp.approval import WhatsAppApprovalBinder
from interfaces.security import PermissionLevel
from security.privilege.contracts import (
    PrivilegeLevel,
    PrivilegeRequest,
    PrivilegeResult,
    PrivilegeStatus,
    privilege_request_fingerprint,
)

NOW = datetime(2026, 10, 2, 21, 0, tzinfo=UTC)


def _privilege_request():
    return PrivilegeRequest(
        protocol_version="1",
        request_id="P10-abc123",
        agent_id="PC-01",
        controller_id="controller-1",
        tool_id="tool.sensitive.execute",
        requested_capability="tool.sensitive.execute",
        risk_level=tuple(CapabilityRisk)[-1],
        privilege_level=PrivilegeLevel.ADMIN,
        reason="Administrative test action.",
        target="PC-01",
        action_description="Administrative test action.",
        scope=(),
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=2),
        approval_required=True,
    )


@dataclass
class State:
    request: PrivilegeRequest
    request_fingerprint: str
    status: PrivilegeStatus


class StateStore:
    def __init__(self, state):
        self.state = state

    def get(self, request_id):
        if request_id != self.state.request.request_id:
            return None
        return self.state


class Broker:
    def __init__(
        self,
        status=PrivilegeStatus.APPROVED,
    ):
        self.status = status
        self.command = None
        self.approver = None

    def apply_approval(
        self,
        *,
        request_id,
        command,
        approver,
    ):
        self.command = command
        self.approver = approver

        return PrivilegeResult(
            request_id=request_id,
            status=self.status,
            timestamp=NOW,
        )


def _environment(
    *,
    state_status=PrivilegeStatus.PENDING,
    broker_status=PrivilegeStatus.APPROVED,
):
    controllers = ControllerRegistry()

    controller = AuthorizedController(
        controller_id="controller-1",
        channel=ChannelKind.WHATSAPP,
        external_sender_id="sender-1",
        status=ControllerStatus.AUTHORIZED,
        created_at=NOW,
        permission_level=PermissionLevel.ADMIN,
    )

    controllers.register(controller)

    sessions = RemoteSessionManager(
        controllers=controllers,
        lifetime=timedelta(minutes=10),
        clock=lambda: NOW,
        id_factory=lambda: "session-1",
    )

    session = sessions.open(controller)
    assert session is not None

    request = _privilege_request()
    fingerprint = privilege_request_fingerprint(
        request
    )

    state = State(
        request=request,
        request_fingerprint=fingerprint,
        status=state_status,
    )

    bindings = RemoteApprovalBindingStore()

    bindings.bind(
        RemoteApprovalBinding(
            request_id=request.request_id,
            controller_id="controller-1",
            channel=ChannelKind.WHATSAPP,
            external_sender_id="sender-1",
            request_fingerprint=fingerprint,
            created_at=NOW,
            expires_at=request.expires_at,
        )
    )

    broker = Broker(
        status=broker_status,
    )

    service = RemotePrivilegeApprovalService(
        controllers=controllers,
        sessions=sessions,
        states=StateStore(state),
        broker=broker,
        bindings=bindings,
    )

    binder = WhatsAppApprovalBinder(
        bindings=bindings,
    )

    return (
        service,
        binder,
        broker,
        session,
        bindings,
        controllers,
    )


def _command(
    binder,
    text="APPROVE P10-abc123",
    *,
    controller_id="controller-1",
    sender_id="sender-1",
    timestamp=None,
):
    return binder.bind(
        text=text,
        controller_id=controller_id,
        external_sender_id=sender_id,
        timestamp=(
            timestamp
            or NOW + timedelta(seconds=10)
        ),
    )


def test_request_specific_approval_reaches_phase10_broker_contract():
    (
        service,
        binder,
        broker,
        session,
        _,
        _,
    ) = _environment()

    command = _command(binder)
    assert command is not None

    result = service.apply(
        command=command,
        session_id=session.session_id,
    )

    assert (
        result.status
        is RemotePrivilegeApprovalStatus.APPLIED
    )
    assert result.privilege_status is PrivilegeStatus.APPROVED

    assert broker.command is not None
    assert broker.command.request_id == "P10-abc123"
    assert broker.command.approver_id == "controller-1"
    assert broker.approver.principal_id == "controller-1"


def test_remote_deny_reaches_same_broker():
    (
        service,
        binder,
        broker,
        session,
        _,
        _,
    ) = _environment(
        broker_status=PrivilegeStatus.DENIED,
    )

    command = _command(
        binder,
        text="DENY P10-abc123",
    )

    assert command is not None
    assert (
        command.decision
        is RemoteApprovalDecision.DENY
    )

    result = service.apply(
        command=command,
        session_id=session.session_id,
    )

    assert result.status is RemotePrivilegeApprovalStatus.APPLIED
    assert result.privilege_status is PrivilegeStatus.DENIED


def test_wrong_request_id_never_builds_authority():
    service, binder, broker, session, _, _ = _environment()

    command = _command(
        binder,
        text="APPROVE P10-wrong",
    )

    assert command is None
    assert broker.command is None


def test_wrong_controller_never_builds_authority():
    _, binder, broker, _, _, _ = _environment()

    command = _command(
        binder,
        controller_id="controller-2",
    )

    assert command is None
    assert broker.command is None


def test_wrong_sender_never_builds_authority():
    _, binder, broker, _, _, _ = _environment()

    command = _command(
        binder,
        sender_id="sender-2",
    )

    assert command is None
    assert broker.command is None


def test_revoked_session_denies_before_broker():
    (
        service,
        binder,
        broker,
        session,
        _,
        _,
    ) = _environment()

    command = _command(binder)
    assert command is not None

    service._sessions.revoke(session.session_id)

    result = service.apply(
        command=command,
        session_id=session.session_id,
    )

    assert result.status is RemotePrivilegeApprovalStatus.DENIED
    assert broker.command is None


def test_already_completed_request_is_denied():
    (
        service,
        binder,
        broker,
        session,
        _,
        _,
    ) = _environment(
        state_status=PrivilegeStatus.COMPLETED,
    )

    command = _command(binder)
    assert command is not None

    result = service.apply(
        command=command,
        session_id=session.session_id,
    )

    assert result.status is RemotePrivilegeApprovalStatus.DENIED
    assert broker.command is None


def test_consumed_binding_cannot_approve_twice():
    (
        service,
        binder,
        broker,
        session,
        _,
        _,
    ) = _environment()

    command = _command(binder)
    assert command is not None

    first = service.apply(
        command=command,
        session_id=session.session_id,
    )

    assert first.status is RemotePrivilegeApprovalStatus.APPLIED

    second_command = _command(binder)

    assert second_command is None
