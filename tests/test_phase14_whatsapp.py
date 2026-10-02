"""PHASE 14 WhatsApp adapter and webhook security tests."""

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta

import pytest

from channels.base.approvals import (
    RemoteApprovalBinding,
    RemoteApprovalBindingStore,
)
from channels.base.contracts import (
    ChannelKind,
    IncomingMessage,
    OutgoingMessage,
    RemoteApprovalDecision,
)
from channels.whatsapp.adapter import WhatsAppChannel
from channels.whatsapp.approval import (
    WhatsAppApprovalBinder,
    WhatsAppApprovalParser,
)
from channels.whatsapp.contracts import (
    WhatsAppOutboundPurpose,
    WhatsAppWebhookError,
    WhatsAppWebhookErrorCode,
)
from channels.whatsapp.webhook import (
    WhatsAppWebhookHandler,
)

NOW = datetime(2026, 10, 2, 20, 0, tzinfo=UTC)

SIGNING_MATERIAL = "unit-test-signing-material"
VERIFICATION_MATERIAL = "unit-test-verification-material"


def _payload(
    *,
    message_id="wamid.test-1",
    sender="628111111111",
    text="hello ORVYN",
    timestamp=None,
):
    epoch = int(
        (
            timestamp
            or NOW
        ).timestamp()
    )

    return {
        "object": "whatsapp_business_account",
        "entry": [
            {
                "id": "waba-test",
                "changes": [
                    {
                        "value": {
                            "messaging_product": "whatsapp",
                            "metadata": {
                                "display_phone_number": "620000",
                                "phone_number_id": "phone-id-1",
                            },
                            "messages": [
                                {
                                    "from": sender,
                                    "id": message_id,
                                    "timestamp": str(epoch),
                                    "text": {
                                        "body": text,
                                    },
                                    "type": "text",
                                }
                            ],
                        },
                        "field": "messages",
                    }
                ],
            }
        ],
    }


def _body(**kwargs):
    return json.dumps(
        _payload(**kwargs),
        separators=(",", ":"),
    ).encode()


def _signature(body):
    digest = hmac.new(
        SIGNING_MATERIAL.encode(),
        body,
        hashlib.sha256,
    ).hexdigest()

    return f"sha256={digest}"


def _handler():
    return WhatsAppWebhookHandler(
        signature_key=SIGNING_MATERIAL,
        verification_value=VERIFICATION_MATERIAL,
    )


def test_webhook_verification_requires_exact_value():
    handler = _handler()

    assert (
        handler.verify_webhook(
            mode="subscribe",
            verification_value=(
                VERIFICATION_MATERIAL
            ),
            challenge="challenge-123",
        )
        == "challenge-123"
    )

    assert (
        handler.verify_webhook(
            mode="subscribe",
            verification_value="wrong",
            challenge="challenge-123",
        )
        is None
    )


def test_valid_signature_and_text_payload_are_accepted():
    handler = _handler()
    body = _body()

    message = handler.receive_event(
        body=body,
        signature=_signature(body),
    )

    assert message.message_id == "wamid.test-1"
    assert message.channel_id == "phone-id-1"
    assert message.sender_id == "628111111111"
    assert message.text == "hello ORVYN"
    assert message.timestamp == NOW


def test_invalid_signature_is_denied_before_parsing():
    body = _body()

    with pytest.raises(
        WhatsAppWebhookError
    ) as exc_info:
        _handler().receive_event(
            body=body,
            signature="sha256=" + ("0" * 64),
        )

    assert (
        exc_info.value.code
        is WhatsAppWebhookErrorCode.INVALID_SIGNATURE
    )


def test_malformed_payload_is_rejected():
    body = b'{"invalid":true}'

    with pytest.raises(
        WhatsAppWebhookError
    ) as exc_info:
        _handler().receive_event(
            body=body,
            signature=_signature(body),
        )

    assert exc_info.value.code in {
        WhatsAppWebhookErrorCode.INVALID_PAYLOAD,
        WhatsAppWebhookErrorCode.UNSUPPORTED_EVENT,
    }


def test_non_text_event_is_rejected():
    payload = _payload()
    message = (
        payload["entry"][0]["changes"][0]
        ["value"]["messages"][0]
    )

    message["type"] = "image"
    message.pop("text")

    body = json.dumps(
        payload,
        separators=(",", ":"),
    ).encode()

    with pytest.raises(
        WhatsAppWebhookError
    ) as exc_info:
        _handler().receive_event(
            body=body,
            signature=_signature(body),
        )

    assert (
        exc_info.value.code
        is WhatsAppWebhookErrorCode.UNSUPPORTED_EVENT
    )


def test_duplicate_webhook_event_is_denied():
    handler = _handler()
    body = _body()
    signature = _signature(body)

    handler.receive_event(
        body=body,
        signature=signature,
    )

    with pytest.raises(
        WhatsAppWebhookError
    ) as exc_info:
        handler.receive_event(
            body=body,
            signature=signature,
        )

    assert (
        exc_info.value.code
        is WhatsAppWebhookErrorCode.DUPLICATE_EVENT
    )


class OutboundStub:
    def __init__(self):
        self.sent = []

    def send(
        self,
        message,
        *,
        purpose,
    ):
        self.sent.append(
            (message, purpose)
        )


def _outgoing():
    return OutgoingMessage(
        message_id="out-1",
        channel_id="phone-id-1",
        recipient_id="628111111111",
        text="ORVYN status",
        timestamp=NOW,
    )


def test_whatsapp_channel_implements_all_outbound_surfaces():
    transport = OutboundStub()

    channel = WhatsAppChannel(
        outbound=transport,
    )

    message = _outgoing()

    channel.send_message(message)
    channel.send_approval_request(message)
    channel.send_status(message)
    channel.send_error(message)

    assert [
        purpose
        for _, purpose in transport.sent
    ] == [
        WhatsAppOutboundPurpose.MESSAGE,
        WhatsAppOutboundPurpose.APPROVAL,
        WhatsAppOutboundPurpose.STATUS,
        WhatsAppOutboundPurpose.ERROR,
    ]


def test_whatsapp_receive_requires_prevalidated_message():
    channel = WhatsAppChannel(
        outbound=OutboundStub(),
    )

    incoming = IncomingMessage(
        message_id="in-1",
        channel_id="phone-id-1",
        sender_id="sender-1",
        timestamp=NOW,
        text="hello",
    )

    assert (
        channel.receive_message(incoming)
        is incoming
    )

    with pytest.raises(ValueError):
        channel.receive_message(
            {"text": "unvalidated"}
        )


def _binding(
    *,
    controller_id="controller-1",
    sender_id="sender-1",
    expires_at=None,
):
    return RemoteApprovalBinding(
        request_id="P10-abc123",
        controller_id=controller_id,
        channel=ChannelKind.WHATSAPP,
        external_sender_id=sender_id,
        request_fingerprint="a" * 64,
        created_at=NOW,
        expires_at=(
            expires_at
            or NOW + timedelta(minutes=2)
        ),
    )


def test_yes_is_not_universal_approval():
    parser = WhatsAppApprovalParser()

    assert parser.parse("YES") is None
    assert parser.parse("APPROVE") is None
    assert parser.parse("APPROVE P10-abc123") is not None


def test_valid_request_specific_approval_binding():
    store = RemoteApprovalBindingStore()
    store.bind(_binding())

    command = WhatsAppApprovalBinder(
        bindings=store,
    ).bind(
        text="APPROVE P10-abc123",
        controller_id="controller-1",
        external_sender_id="sender-1",
        timestamp=NOW + timedelta(seconds=10),
    )

    assert command is not None
    assert command.request_id == "P10-abc123"
    assert (
        command.decision
        is RemoteApprovalDecision.APPROVE
    )
    assert command.request_fingerprint == "a" * 64


def test_wrong_request_id_is_denied():
    store = RemoteApprovalBindingStore()
    store.bind(_binding())

    command = WhatsAppApprovalBinder(
        bindings=store,
    ).bind(
        text="APPROVE P10-wrong",
        controller_id="controller-1",
        external_sender_id="sender-1",
        timestamp=NOW + timedelta(seconds=10),
    )

    assert command is None


def test_wrong_controller_is_denied():
    store = RemoteApprovalBindingStore()
    store.bind(_binding())

    command = WhatsAppApprovalBinder(
        bindings=store,
    ).bind(
        text="APPROVE P10-abc123",
        controller_id="wrong-controller",
        external_sender_id="sender-1",
        timestamp=NOW + timedelta(seconds=10),
    )

    assert command is None


def test_wrong_sender_is_denied():
    store = RemoteApprovalBindingStore()
    store.bind(_binding())

    command = WhatsAppApprovalBinder(
        bindings=store,
    ).bind(
        text="APPROVE P10-abc123",
        controller_id="controller-1",
        external_sender_id="wrong-sender",
        timestamp=NOW + timedelta(seconds=10),
    )

    assert command is None


def test_expired_approval_binding_is_denied():
    store = RemoteApprovalBindingStore()

    store.bind(
        _binding(
            expires_at=NOW + timedelta(seconds=5),
        )
    )

    command = WhatsAppApprovalBinder(
        bindings=store,
    ).bind(
        text="APPROVE P10-abc123",
        controller_id="controller-1",
        external_sender_id="sender-1",
        timestamp=NOW + timedelta(seconds=6),
    )

    assert command is None


def test_consumed_approval_cannot_be_replayed():
    store = RemoteApprovalBindingStore()
    store.bind(_binding())

    assert store.consume("P10-abc123") is True

    command = WhatsAppApprovalBinder(
        bindings=store,
    ).bind(
        text="APPROVE P10-abc123",
        controller_id="controller-1",
        external_sender_id="sender-1",
        timestamp=NOW + timedelta(seconds=10),
    )

    assert command is None


def test_denial_is_also_request_specific():
    store = RemoteApprovalBindingStore()
    store.bind(_binding())

    command = WhatsAppApprovalBinder(
        bindings=store,
    ).bind(
        text="DENY P10-abc123",
        controller_id="controller-1",
        external_sender_id="sender-1",
        timestamp=NOW + timedelta(seconds=10),
    )

    assert command is not None
    assert (
        command.decision
        is RemoteApprovalDecision.DENY
    )
