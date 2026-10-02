"""Request-specific WhatsApp approval parsing and binding."""

import re
from datetime import datetime

from channels.base.approvals import (
    RemoteApprovalBindingStore,
)
from channels.base.contracts import (
    ChannelKind,
    RemoteApprovalCommand,
    RemoteApprovalDecision,
)
from channels.whatsapp.contracts import (
    WhatsAppApprovalIntent,
)

_APPROVAL_PATTERN = re.compile(
    r"^(APPROVE|DENY)[ ]+"
    r"([A-Za-z0-9][A-Za-z0-9._:-]{0,127})$",
    re.IGNORECASE,
)


class WhatsAppApprovalParser:
    """No YES/NO universal approvals."""

    def parse(
        self,
        text: str,
    ) -> WhatsAppApprovalIntent | None:
        match = _APPROVAL_PATTERN.fullmatch(
            text.strip()
        )

        if match is None:
            return None

        decision_text = match.group(1).upper()

        decision = (
            RemoteApprovalDecision.APPROVE
            if decision_text == "APPROVE"
            else RemoteApprovalDecision.DENY
        )

        return WhatsAppApprovalIntent(
            decision=decision,
            request_id=match.group(2),
        )


class WhatsAppApprovalBinder:
    def __init__(
        self,
        *,
        bindings: RemoteApprovalBindingStore,
        parser: WhatsAppApprovalParser | None = None,
    ) -> None:
        self._bindings = bindings
        self._parser = (
            parser
            or WhatsAppApprovalParser()
        )

    def bind(
        self,
        *,
        text: str,
        controller_id: str,
        external_sender_id: str,
        timestamp: datetime,
    ) -> RemoteApprovalCommand | None:
        intent = self._parser.parse(text)

        if intent is None:
            return None

        return self._bindings.build_command(
            request_id=intent.request_id,
            controller_id=controller_id,
            channel=ChannelKind.WHATSAPP,
            external_sender_id=external_sender_id,
            decision=intent.decision,
            timestamp=timestamp,
        )
