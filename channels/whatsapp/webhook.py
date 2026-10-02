"""WhatsApp webhook parsing and authenticity boundary."""

import hashlib
import hmac
import json
from collections import deque
from datetime import UTC, datetime
from typing import Any

from channels.base.contracts import IncomingMessage
from channels.whatsapp.contracts import (
    WhatsAppWebhookError,
    WhatsAppWebhookErrorCode,
)


class WhatsAppWebhookHandler:
    """Local webhook validation.

    Runtime verification/signing material is injected by configuration.
    It is never written to audit events or message metadata.
    """

    def __init__(
        self,
        *,
        signature_key: str,
        verification_value: str,
        max_dedup_events: int = 4096,
    ) -> None:
        if not signature_key:
            raise ValueError(
                "webhook signature material must not be empty."
            )

        if not verification_value:
            raise ValueError(
                "webhook verification material must not be empty."
            )

        if max_dedup_events <= 0:
            raise ValueError(
                "max_dedup_events must be positive."
            )

        self._signature_key = signature_key.encode(
            "utf-8"
        )
        self._verification_value = verification_value
        self._max_dedup_events = max_dedup_events

        self._dedup_order: deque[
            tuple[str, str, str]
        ] = deque()

        self._dedup: set[
            tuple[str, str, str]
        ] = set()

    def verify_webhook(
        self,
        *,
        mode: str,
        verification_value: str,
        challenge: str,
    ) -> str | None:
        if mode != "subscribe":
            return None

        if not challenge:
            return None

        if not hmac.compare_digest(
            verification_value,
            self._verification_value,
        ):
            return None

        return challenge

    def validate_signature(
        self,
        *,
        body: bytes,
        signature: str,
    ) -> bool:
        prefix = "sha256="

        if not signature.startswith(prefix):
            return False

        supplied = signature[len(prefix):]

        if len(supplied) != 64:
            return False

        expected = hmac.new(
            self._signature_key,
            body,
            hashlib.sha256,
        ).hexdigest()

        return hmac.compare_digest(
            supplied,
            expected,
        )

    def receive_event(
        self,
        *,
        body: bytes,
        signature: str,
    ) -> IncomingMessage:
        if not self.validate_signature(
            body=body,
            signature=signature,
        ):
            raise WhatsAppWebhookError(
                WhatsAppWebhookErrorCode.INVALID_SIGNATURE,
                "WhatsApp webhook signature denied.",
            )

        message = self.parse_message(body)

        if not self.deduplicate_event(message):
            raise WhatsAppWebhookError(
                WhatsAppWebhookErrorCode.DUPLICATE_EVENT,
                "Duplicate WhatsApp event denied.",
            )

        return message

    def parse_message(
        self,
        body: bytes,
    ) -> IncomingMessage:
        try:
            raw = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise WhatsAppWebhookError(
                WhatsAppWebhookErrorCode.INVALID_PAYLOAD,
                "WhatsApp webhook payload is invalid.",
            ) from exc

        if not isinstance(raw, dict):
            raise WhatsAppWebhookError(
                WhatsAppWebhookErrorCode.INVALID_PAYLOAD,
                "WhatsApp webhook root must be an object.",
            )

        if raw.get("object") != "whatsapp_business_account":
            raise WhatsAppWebhookError(
                WhatsAppWebhookErrorCode.INVALID_PAYLOAD,
                "Unexpected WhatsApp webhook object.",
            )

        try:
            entry = self._first_object(
                raw["entry"],
                "entry",
            )

            change = self._first_object(
                entry["changes"],
                "changes",
            )

            value = self._object(
                change["value"],
                "value",
            )

            metadata = self._object(
                value["metadata"],
                "metadata",
            )

            message = self._first_object(
                value["messages"],
                "messages",
            )
        except (KeyError, IndexError, TypeError) as exc:
            raise WhatsAppWebhookError(
                WhatsAppWebhookErrorCode.UNSUPPORTED_EVENT,
                "Webhook does not contain a supported message.",
            ) from exc

        message_type = message.get("type")

        if message_type != "text":
            raise WhatsAppWebhookError(
                WhatsAppWebhookErrorCode.UNSUPPORTED_EVENT,
                "Only WhatsApp text messages are accepted.",
            )

        text_object = self._object(
            message.get("text"),
            "text",
        )

        sender_id = self._normalized_string(
            message.get("from"),
            "from",
        )

        message_id = self._normalized_string(
            message.get("id"),
            "id",
        )

        channel_id = self._normalized_string(
            metadata.get("phone_number_id"),
            "phone_number_id",
        )

        body_text = self._normalized_string(
            text_object.get("body"),
            "text.body",
        )

        timestamp = self._timestamp(
            message.get("timestamp")
        )

        safe_metadata: list[tuple[str, str]] = [
            ("message_type", "text"),
        ]

        waba_id = entry.get("id")

        if (
            isinstance(waba_id, str)
            and waba_id
            and waba_id == waba_id.strip()
        ):
            safe_metadata.append(
                ("waba_id", waba_id)
            )

        return IncomingMessage(
            message_id=message_id,
            channel_id=channel_id,
            sender_id=sender_id,
            timestamp=timestamp,
            text=body_text,
            metadata=tuple(safe_metadata),
        )

    def deduplicate_event(
        self,
        message: IncomingMessage,
    ) -> bool:
        key = (
            message.channel_id,
            message.sender_id,
            message.message_id,
        )

        if key in self._dedup:
            return False

        self._dedup.add(key)
        self._dedup_order.append(key)

        while (
            len(self._dedup_order)
            > self._max_dedup_events
        ):
            oldest = self._dedup_order.popleft()
            self._dedup.discard(oldest)

        return True

    @staticmethod
    def _first_object(
        value: Any,
        name: str,
    ) -> dict[str, Any]:
        if not isinstance(value, list) or not value:
            raise TypeError(
                f"{name} must be a non-empty list."
            )

        return WhatsAppWebhookHandler._object(
            value[0],
            name,
        )

    @staticmethod
    def _object(
        value: Any,
        name: str,
    ) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise TypeError(
                f"{name} must be an object."
            )

        return value

    @staticmethod
    def _normalized_string(
        value: Any,
        name: str,
    ) -> str:
        if (
            not isinstance(value, str)
            or not value
            or value != value.strip()
        ):
            raise WhatsAppWebhookError(
                WhatsAppWebhookErrorCode.INVALID_PAYLOAD,
                f"{name} must be a normalized string.",
            )

        return value

    @staticmethod
    def _timestamp(
        value: Any,
    ) -> datetime:
        if not isinstance(value, (str, int)):
            raise WhatsAppWebhookError(
                WhatsAppWebhookErrorCode.INVALID_PAYLOAD,
                "message timestamp is invalid.",
            )

        try:
            numeric = int(value)

            timestamp = datetime.fromtimestamp(
                numeric,
                UTC,
            )
        except (ValueError, OverflowError, OSError) as exc:
            raise WhatsAppWebhookError(
                WhatsAppWebhookErrorCode.INVALID_PAYLOAD,
                "message timestamp is invalid.",
            ) from exc

        return timestamp
