"""Privilege approval notifications across removable channels."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from channels.base.approvals import (
    RemoteApprovalBinding,
    RemoteApprovalBindingStore,
)
from channels.base.contracts import (
    ControllerStatus,
    OutgoingMessage,
)
from channels.base.identity import ControllerRegistry
from channels.base.registry import ChannelEndpointRegistry
from channels.base.safety import ChannelOutputFilter
from security.privilege.contracts import (
    PrivilegeRequest,
    privilege_request_fingerprint,
)
from security.privilege.notifier import ApprovalNotifier


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_id() -> str:
    return uuid4().hex


class ApprovalNotificationTarget(Protocol):
    def notify_pending(
        self,
        request: PrivilegeRequest,
    ) -> None:
        ...


class CompositeApprovalNotifier:
    """Fan out one pending request without changing PrivilegeBroker."""

    def __init__(
        self,
        *targets: ApprovalNotifier | ApprovalNotificationTarget,
    ) -> None:
        if not targets:
            raise ValueError(
                "at least one approval notification target is required."
            )

        self._targets = targets

    def notify_pending(
        self,
        request: PrivilegeRequest,
    ) -> None:
        errors: list[Exception] = []

        for target in self._targets:
            try:
                target.notify_pending(request)
            except Exception as exc:
                errors.append(exc)

        if errors:
            raise RuntimeError(
                "one or more approval notification targets failed."
            ) from errors[0]


class RemoteApprovalNotifier:
    """Publish pending approval metadata to the bound user channel."""

    def __init__(
        self,
        *,
        controllers: ControllerRegistry,
        endpoints: ChannelEndpointRegistry,
        bindings: RemoteApprovalBindingStore,
        output_filter: ChannelOutputFilter,
        clock: Callable[[], datetime] = _utc_now,
        id_factory: Callable[[], str] = _new_id,
    ) -> None:
        self._controllers = controllers
        self._endpoints = endpoints
        self._bindings = bindings
        self._output_filter = output_filter
        self._clock = clock
        self._id_factory = id_factory

    def notify_pending(
        self,
        request: PrivilegeRequest,
    ) -> None:
        now = self._clock()

        controller = self._controllers.get(
            request.controller_id
        )

        if controller is None:
            raise RuntimeError(
                "privilege controller is not registered."
            )

        if controller.status is not ControllerStatus.AUTHORIZED:
            raise RuntimeError(
                "privilege controller is not authorized."
            )

        if (
            controller.expires_at is not None
            and controller.expires_at <= now
        ):
            raise RuntimeError(
                "privilege controller binding expired."
            )

        endpoint = self._endpoints.get(
            controller.channel
        )

        if endpoint is None:
            raise RuntimeError(
                "no remote channel endpoint is configured."
            )

        fingerprint = privilege_request_fingerprint(
            request
        )

        binding = RemoteApprovalBinding(
            request_id=request.request_id,
            controller_id=controller.controller_id,
            channel=controller.channel,
            external_sender_id=(
                controller.external_sender_id
            ),
            request_fingerprint=fingerprint,
            created_at=now,
            expires_at=request.expires_at,
        )

        existing = self._bindings.get(
            request.request_id
        )

        if existing is not None:
            if existing != binding:
                raise RuntimeError(
                    "conflicting remote approval binding."
                )
            return

        text = self._output_filter.validate(
            self._format_request(request)
        )

        self._bindings.bind(binding)

        try:
            endpoint.adapter.send_approval_request(
                OutgoingMessage(
                    message_id=self._id_factory(),
                    channel_id=endpoint.channel_id,
                    recipient_id=(
                        controller.external_sender_id
                    ),
                    text=text,
                    timestamp=now,
                    metadata=(
                        (
                            "request_id",
                            request.request_id,
                        ),
                        (
                            "purpose",
                            "privilege_approval",
                        ),
                    ),
                )
            )
        except Exception:
            self._bindings.revoke(
                request.request_id
            )
            raise

    @staticmethod
    def _format_request(
        request: PrivilegeRequest,
    ) -> str:
        return (
            "Privileged action requires approval.\n\n"
            f"Target: {request.target}\n"
            f"Action: {request.action_description}\n"
            f"Risk: {request.risk_level.value}\n"
            f"Expires: {request.expires_at.isoformat()}\n\n"
            f"APPROVE {request.request_id}\n"
            f"DENY {request.request_id}"
        )
