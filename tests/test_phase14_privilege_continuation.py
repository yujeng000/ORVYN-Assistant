"""PHASE 14 request-specific approval to scoped execution."""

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

NOW = datetime(2026, 10, 2, 22, 0, tzinfo=UTC)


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


class ContinuationBroker:
    def __init__(self):
        self.approval = None
        self.execution_identity = None

    def apply_approval(
        self,
        *,
        request_id,
        command,
        approver,
    ):
        self.approval = command

        return PrivilegeResult(
            request_id=request_id,
            status=PrivilegeStatus.APPROVED,
            timestamp=NOW,
        )

    def execute(
        self,
        *,
        request_id,
        caller_identity,
    ):
        self.execution_identity = caller_identity

        return PrivilegeResult(
            request_id=request_id,
            status=PrivilegeStatus.COMPLETED,
            timestamp=NOW,
        )


def test_remote_approval_continues_only_through_broker_execute():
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
        lifetime=timedelta(minutes=5),
        clock=lambda: NOW,
        id_factory=lambda: "session-1",
    )

    session = sessions.open(controller)
    assert session is not None

    request = PrivilegeRequest(
        protocol_version="1",
        request_id="P10-scoped-1",
        agent_id="PC-01",
        controller_id="controller-1",
        tool_id="tool.sensitive.execute",
        requested_capability="tool.sensitive.execute",
        risk_level=tuple(CapabilityRisk)[-1],
        privilege_level=PrivilegeLevel.ADMIN,
        reason="Scoped administrative action.",
        target="PC-01",
        action_description="Scoped administrative action.",
        scope=(),
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=1),
        approval_required=True,
    )

    fingerprint = privilege_request_fingerprint(
        request
    )

    state = State(
        request=request,
        request_fingerprint=fingerprint,
        status=PrivilegeStatus.PENDING,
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

    broker = ContinuationBroker()

    service = RemotePrivilegeApprovalService(
        controllers=controllers,
        sessions=sessions,
        states=StateStore(state),
        broker=broker,
        bindings=bindings,
    )

    command = WhatsAppApprovalBinder(
        bindings=bindings,
    ).bind(
        text="APPROVE P10-scoped-1",
        controller_id="controller-1",
        external_sender_id="sender-1",
        timestamp=NOW + timedelta(seconds=5),
    )

    assert command is not None

    result = service.apply_and_execute(
        command=command,
        session_id=session.session_id,
    )

    assert (
        result.status
        is RemotePrivilegeApprovalStatus.EXECUTED
    )
    assert result.privilege_status is PrivilegeStatus.COMPLETED

    assert broker.approval is not None
    assert broker.approval.request_id == "P10-scoped-1"

    assert broker.execution_identity is not None
    assert (
        broker.execution_identity.principal_id
        == "controller-1"
    )
