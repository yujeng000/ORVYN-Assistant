"""Request-specific remote approval identity binding."""

from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum

from channels.base.contracts import (
    ChannelKind,
    RemoteApprovalCommand,
    RemoteApprovalDecision,
)


class RemoteApprovalBindingStatus(StrEnum):
    ACTIVE = "active"
    CONSUMED = "consumed"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class RemoteApprovalBinding:
    request_id: str
    controller_id: str
    channel: ChannelKind
    external_sender_id: str
    request_fingerprint: str
    created_at: datetime
    expires_at: datetime
    status: RemoteApprovalBindingStatus = (
        RemoteApprovalBindingStatus.ACTIVE
    )

    def __post_init__(self) -> None:
        for name, value in (
            ("request_id", self.request_id),
            ("controller_id", self.controller_id),
            ("external_sender_id", self.external_sender_id),
            ("request_fingerprint", self.request_fingerprint),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a normalized non-empty string."
                )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "approval binding created_at must be timezone-aware."
            )

        if self.expires_at.tzinfo is None:
            raise ValueError(
                "approval binding expires_at must be timezone-aware."
            )

        if self.expires_at <= self.created_at:
            raise ValueError(
                "approval binding expiration must follow creation."
            )


class RemoteApprovalBindingStore:
    """Bindings originate from trusted pending privilege state."""

    def __init__(self) -> None:
        self._records: dict[
            str,
            RemoteApprovalBinding,
        ] = {}

    def bind(
        self,
        binding: RemoteApprovalBinding,
    ) -> None:
        if binding.request_id in self._records:
            raise ValueError(
                "approval request is already channel-bound."
            )

        self._records[
            binding.request_id
        ] = binding

    def get(
        self,
        request_id: str,
    ) -> RemoteApprovalBinding | None:
        return self._records.get(request_id)

    def build_command(
        self,
        *,
        request_id: str,
        controller_id: str,
        channel: ChannelKind,
        external_sender_id: str,
        decision: RemoteApprovalDecision,
        timestamp: datetime,
    ) -> RemoteApprovalCommand | None:
        binding = self.get(request_id)

        if binding is None:
            return None

        if (
            binding.status
            is not RemoteApprovalBindingStatus.ACTIVE
        ):
            return None

        if binding.expires_at <= timestamp:
            return None

        if binding.controller_id != controller_id:
            return None

        if binding.channel is not channel:
            return None

        if (
            binding.external_sender_id
            != external_sender_id
        ):
            return None

        return RemoteApprovalCommand(
            request_id=binding.request_id,
            controller_id=binding.controller_id,
            channel=binding.channel,
            external_sender_id=(
                binding.external_sender_id
            ),
            decision=decision,
            request_fingerprint=(
                binding.request_fingerprint
            ),
            timestamp=timestamp,
            expires_at=binding.expires_at,
        )

    def consume(
        self,
        request_id: str,
    ) -> bool:
        binding = self.get(request_id)

        if binding is None:
            return False

        if (
            binding.status
            is not RemoteApprovalBindingStatus.ACTIVE
        ):
            return False

        self._records[request_id] = replace(
            binding,
            status=RemoteApprovalBindingStatus.CONSUMED,
        )

        return True

    def revoke(
        self,
        request_id: str,
    ) -> bool:
        binding = self.get(request_id)

        if binding is None:
            return False

        if (
            binding.status
            is not RemoteApprovalBindingStatus.ACTIVE
        ):
            return False

        self._records[request_id] = replace(
            binding,
            status=RemoteApprovalBindingStatus.REVOKED,
        )

        return True
