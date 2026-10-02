"""Authenticated transport-neutral Channel Gateway."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Protocol
from uuid import uuid4

from channels.base.audit import (
    ChannelAuditEvent,
    ChannelAuditEventType,
    ChannelAuditSink,
)
from channels.base.contracts import (
    ChannelKind,
    IncomingMessage,
)
from channels.base.identity import ControllerRegistry
from channels.base.replay import (
    MessageReplayGuard,
    ReplayDecision,
)
from channels.base.safety import (
    ChannelOutputFilter,
    ChannelOutputRejected,
)
from channels.base.sessions import RemoteSessionManager
from interfaces.master_ai import (
    MasterAIRequest,
    MasterAIResult,
    MasterAIStatus,
)
from interfaces.security import (
    IdentityType,
    RequestIdentity,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_id() -> str:
    return uuid4().hex


class ChannelGatewayStatus(StrEnum):
    ACCEPTED = "accepted"
    DENIED = "denied"
    RATE_LIMITED = "rate_limited"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ChannelGatewayResult:
    status: ChannelGatewayStatus
    request_id: str | None
    controller_id: str | None
    text: str | None
    master_status: MasterAIStatus | None = None
    error_code: str | None = None


class MasterAIChannelBoundary(Protocol):
    def execute(
        self,
        request: MasterAIRequest,
    ) -> MasterAIResult:
        ...


class ChannelRateLimiter(Protocol):
    def allow(
        self,
        key: str,
    ) -> bool:
        ...


class ChannelGateway:
    """No transport-specific or WhatsApp-specific implementation."""

    def __init__(
        self,
        *,
        channel: ChannelKind,
        controllers: ControllerRegistry,
        sessions: RemoteSessionManager,
        replay: MessageReplayGuard,
        rate_limiter: ChannelRateLimiter,
        master_ai: MasterAIChannelBoundary,
        audit: ChannelAuditSink,
        output_filter: ChannelOutputFilter,
        max_message_chars: int,
        request_ttl: timedelta,
        clock: Callable[[], datetime] = _utc_now,
        id_factory: Callable[[], str] = _new_id,
    ) -> None:
        if max_message_chars <= 0:
            raise ValueError(
                "max_message_chars must be positive."
            )

        if request_ttl <= timedelta(0):
            raise ValueError(
                "request_ttl must be positive."
            )

        self._channel = channel
        self._controllers = controllers
        self._sessions = sessions
        self._replay = replay
        self._rate_limiter = rate_limiter
        self._master_ai = master_ai
        self._audit = audit
        self._output_filter = output_filter
        self._max_message_chars = max_message_chars
        self._request_ttl = request_ttl
        self._clock = clock
        self._id_factory = id_factory

    def handle(
        self,
        message: object,
        *,
        session_id: str,
    ) -> ChannelGatewayResult:
        if not isinstance(message, IncomingMessage):
            return ChannelGatewayResult(
                status=ChannelGatewayStatus.DENIED,
                request_id=None,
                controller_id=None,
                text=None,
                error_code="INVALID_MESSAGE",
            )

        self._record(
            message=message,
            event_type=ChannelAuditEventType.RECEIVED,
        )

        now = self._clock()

        controller = self._controllers.authorize_sender(
            channel=self._channel,
            external_sender_id=message.sender_id,
            now=now,
        )

        if controller is None:
            return self._deny(
                message,
                controller_id=None,
                code="CONTROLLER_DENIED",
            )

        session = self._sessions.validate(
            session_id=session_id,
            controller_id=controller.controller_id,
            channel=self._channel,
        )

        if session is None:
            return self._deny(
                message,
                controller_id=controller.controller_id,
                code="SESSION_DENIED",
            )

        if len(message.text) > self._max_message_chars:
            return self._deny(
                message,
                controller_id=controller.controller_id,
                code="MESSAGE_TOO_LARGE",
            )

        replay_decision = self._replay.claim(
            channel=self._channel,
            message=message,
        )

        if replay_decision is not ReplayDecision.ALLOW:
            self._record(
                message=message,
                event_type=(
                    ChannelAuditEventType.REPLAY_DENIED
                ),
                controller_id=controller.controller_id,
                reason_code=replay_decision.value,
            )

            return ChannelGatewayResult(
                status=ChannelGatewayStatus.DENIED,
                request_id=None,
                controller_id=controller.controller_id,
                text=None,
                error_code=(
                    f"REPLAY_{replay_decision.value.upper()}"
                ),
            )

        rate_key = (
            f"{self._channel.value}:"
            f"{message.channel_id}:"
            f"{message.sender_id}"
        )

        if not self._rate_limiter.allow(rate_key):
            self._record(
                message=message,
                event_type=(
                    ChannelAuditEventType.RATE_LIMITED
                ),
                controller_id=controller.controller_id,
                reason_code="RATE_LIMITED",
            )

            return ChannelGatewayResult(
                status=ChannelGatewayStatus.RATE_LIMITED,
                request_id=None,
                controller_id=controller.controller_id,
                text=None,
                error_code="RATE_LIMITED",
            )

        request_id = self._id_factory()

        master_request = MasterAIRequest(
            request_id=request_id,
            conversation_id=(
                f"{self._channel.value}:"
                f"{controller.controller_id}"
            ),
            controller_id=controller.controller_id,
            identity=RequestIdentity(
                principal_id=controller.controller_id,
                identity_type=IdentityType.USER,
                permission_level=(
                    controller.permission_level
                ),
            ),
            text=message.text,
            created_at=now,
            expires_at=now + self._request_ttl,
            session_id=session.session_id,
            source_channel=self._channel.value,
        )

        self._record(
            message=message,
            event_type=ChannelAuditEventType.ACCEPTED,
            controller_id=controller.controller_id,
            request_id=request_id,
        )

        try:
            result = self._master_ai.execute(
                master_request
            )
        except Exception:
            return ChannelGatewayResult(
                status=ChannelGatewayStatus.ERROR,
                request_id=request_id,
                controller_id=controller.controller_id,
                text=None,
                error_code="MASTER_AI_FAILED",
            )

        outbound = result.text

        if outbound is not None:
            try:
                outbound = self._output_filter.validate(
                    outbound
                )
            except ChannelOutputRejected:
                self._record(
                    message=message,
                    event_type=(
                        ChannelAuditEventType.OUTBOUND_BLOCKED
                    ),
                    controller_id=controller.controller_id,
                    request_id=request_id,
                    reason_code="SECRET_BLOCKED",
                )

                return ChannelGatewayResult(
                    status=ChannelGatewayStatus.ERROR,
                    request_id=request_id,
                    controller_id=controller.controller_id,
                    text=None,
                    master_status=result.status,
                    error_code="OUTBOUND_BLOCKED",
                )

        self._record(
            message=message,
            event_type=ChannelAuditEventType.RESULT,
            controller_id=controller.controller_id,
            request_id=request_id,
            reason_code=result.status.value,
        )

        return ChannelGatewayResult(
            status=ChannelGatewayStatus.ACCEPTED,
            request_id=request_id,
            controller_id=controller.controller_id,
            text=outbound,
            master_status=result.status,
            error_code=(
                None
                if result.error is None
                else result.status.value
            ),
        )

    def _deny(
        self,
        message: IncomingMessage,
        *,
        controller_id: str | None,
        code: str,
    ) -> ChannelGatewayResult:
        self._record(
            message=message,
            event_type=ChannelAuditEventType.DENIED,
            controller_id=controller_id,
            reason_code=code,
        )

        return ChannelGatewayResult(
            status=ChannelGatewayStatus.DENIED,
            request_id=None,
            controller_id=controller_id,
            text=None,
            error_code=code,
        )

    def _record(
        self,
        *,
        message: IncomingMessage,
        event_type: ChannelAuditEventType,
        controller_id: str | None = None,
        request_id: str | None = None,
        reason_code: str | None = None,
    ) -> None:
        self._audit.record(
            ChannelAuditEvent(
                timestamp=self._clock(),
                event_type=event_type,
                channel=self._channel,
                channel_id=message.channel_id,
                message_id=message.message_id,
                controller_id=controller_id,
                request_id=request_id,
                reason_code=reason_code,
            )
        )
