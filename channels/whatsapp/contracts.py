"""WhatsApp-specific typed adapter contracts."""

from dataclasses import dataclass
from enum import StrEnum

from channels.base.contracts import (
    RemoteApprovalDecision,
)


class WhatsAppWebhookErrorCode(StrEnum):
    INVALID_SIGNATURE = "invalid_signature"
    INVALID_PAYLOAD = "invalid_payload"
    UNSUPPORTED_EVENT = "unsupported_event"
    DUPLICATE_EVENT = "duplicate_event"


class WhatsAppWebhookError(RuntimeError):
    def __init__(
        self,
        code: WhatsAppWebhookErrorCode,
        message: str,
    ) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class WhatsAppApprovalIntent:
    decision: RemoteApprovalDecision
    request_id: str

    def __post_init__(self) -> None:
        if (
            not self.request_id
            or self.request_id != self.request_id.strip()
        ):
            raise ValueError(
                "approval request_id must be normalized."
            )


class WhatsAppOutboundPurpose(StrEnum):
    MESSAGE = "message"
    APPROVAL = "approval"
    STATUS = "status"
    ERROR = "error"
