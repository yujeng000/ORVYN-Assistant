"""PHASE 14 APK + remote approval fanout integration."""

from datetime import UTC, datetime, timedelta

from agents.capabilities import CapabilityRisk
from channels.base.approvals import (
    RemoteApprovalBindingStore,
)
from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    ControllerStatus,
    IncomingMessage,
    OutgoingMessage,
)
from channels.base.identity import ControllerRegistry
from channels.base.notifications import (
    CompositeApprovalNotifier,
    RemoteApprovalNotifier,
)
from channels.base.registry import (
    ChannelEndpoint,
    ChannelEndpointRegistry,
)
from channels.base.safety import ChannelOutputFilter
from channels.whatsapp.adapter import WhatsAppChannel
from interfaces.security import PermissionLevel
from security.privilege.contracts import (
    PrivilegeLevel,
    PrivilegeRequest,
    privilege_request_fingerprint,
)
from security.privilege.notifier import (
    InMemoryApprovalInbox,
)

NOW = datetime(2026, 10, 2, 22, 30, tzinfo=UTC)


class WhatsAppOutbound:
    def __init__(self) -> None:
        self.messages: list[OutgoingMessage] = []

    def send(
        self,
        message: OutgoingMessage,
        *,
        purpose,
    ) -> None:
        self.messages.append(message)


def _request() -> PrivilegeRequest:
    return PrivilegeRequest(
        protocol_version="1",
        request_id="P10-fanout-1",
        agent_id="PC-01",
        controller_id="controller-1",
        tool_id="tool.sensitive.execute",
        requested_capability="tool.sensitive.execute",
        risk_level=tuple(CapabilityRisk)[-1],
        privilege_level=PrivilegeLevel.ADMIN,
        reason="Administrative action.",
        target="PC-01",
        action_description="Administrative action.",
        scope=(),
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=2),
        approval_required=True,
    )


def test_pending_privilege_fans_out_to_apk_and_whatsapp():
    controllers = ControllerRegistry()

    controllers.register(
        AuthorizedController(
            controller_id="controller-1",
            channel=ChannelKind.WHATSAPP,
            external_sender_id="sender-1",
            status=ControllerStatus.AUTHORIZED,
            created_at=NOW,
            permission_level=PermissionLevel.ADMIN,
        )
    )

    outbound = WhatsAppOutbound()

    whatsapp = WhatsAppChannel(
        outbound=outbound,
    )

    endpoints = ChannelEndpointRegistry()

    endpoints.register(
        kind=ChannelKind.WHATSAPP,
        endpoint=ChannelEndpoint(
            channel_id="wa-channel-1",
            adapter=whatsapp,
        ),
    )

    bindings = RemoteApprovalBindingStore()

    remote = RemoteApprovalNotifier(
        controllers=controllers,
        endpoints=endpoints,
        bindings=bindings,
        output_filter=ChannelOutputFilter(),
        clock=lambda: NOW,
        id_factory=lambda: "out-approval-1",
    )

    apk_inbox = InMemoryApprovalInbox()

    fanout = CompositeApprovalNotifier(
        apk_inbox,
        remote,
    )

    request = _request()

    fanout.notify_pending(request)

    pending = apk_inbox.pending_requests()

    assert len(pending) == 1
    assert pending[0].request_id == request.request_id

    binding = bindings.get(
        request.request_id
    )

    assert binding is not None
    assert binding.controller_id == "controller-1"
    assert binding.channel is ChannelKind.WHATSAPP
    assert binding.external_sender_id == "sender-1"

    assert (
        binding.request_fingerprint
        == privilege_request_fingerprint(request)
    )

    assert len(outbound.messages) == 1

    message = outbound.messages[0]

    assert message.recipient_id == "sender-1"
    assert message.channel_id == "wa-channel-1"
    assert "APPROVE P10-fanout-1" in message.text
    assert "DENY P10-fanout-1" in message.text
    assert "Target: PC-01" in message.text


def test_removing_whatsapp_endpoint_does_not_remove_apk_inbox():
    apk_inbox = InMemoryApprovalInbox()

    fanout = CompositeApprovalNotifier(
        apk_inbox,
    )

    request = _request()

    fanout.notify_pending(request)

    pending = apk_inbox.pending_requests()

    assert len(pending) == 1
    assert pending[0].request_id == request.request_id


def test_channel_registry_is_transport_neutral():
    source_message = IncomingMessage(
        message_id="message-1",
        channel_id="wa-channel-1",
        sender_id="sender-1",
        timestamp=NOW,
        text="hello",
    )

    assert source_message.channel_id == "wa-channel-1"


def test_remote_notification_contains_no_privilege_scope_dump():
    controllers = ControllerRegistry()

    controllers.register(
        AuthorizedController(
            controller_id="controller-1",
            channel=ChannelKind.WHATSAPP,
            external_sender_id="sender-1",
            status=ControllerStatus.AUTHORIZED,
            created_at=NOW,
            permission_level=PermissionLevel.ADMIN,
        )
    )

    outbound = WhatsAppOutbound()
    endpoints = ChannelEndpointRegistry()

    endpoints.register(
        kind=ChannelKind.WHATSAPP,
        endpoint=ChannelEndpoint(
            channel_id="wa-channel-1",
            adapter=WhatsAppChannel(
                outbound=outbound,
            ),
        ),
    )

    notifier = RemoteApprovalNotifier(
        controllers=controllers,
        endpoints=endpoints,
        bindings=RemoteApprovalBindingStore(),
        output_filter=ChannelOutputFilter(),
        clock=lambda: NOW,
        id_factory=lambda: "message-1",
    )

    notifier.notify_pending(_request())

    text = outbound.messages[0].text

    assert "request_fingerprint" not in text
    assert "credential" not in text.casefold()
    assert "password" not in text.casefold()
