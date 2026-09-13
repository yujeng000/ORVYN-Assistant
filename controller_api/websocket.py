"""Authenticated bounded WebSocket message boundary."""

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from controller_api.audit import (
    ApiAuditEvent,
    ApiAuditEventType,
    ApiAuditSink,
)
from controller_api.contracts import ApiRequest, ApiResponse
from controller_api.gateway import ControllerApiGateway


class WebSocketState(StrEnum):
    OPEN = "open"
    CLOSED = "closed"


@dataclass(frozen=True, slots=True)
class WebSocketResult:
    response: ApiResponse | None
    state: WebSocketState
    close_reason: str | None = None


class SecureWebSocketChannel:
    def __init__(
        self,
        *,
        gateway: ControllerApiGateway,
        audit: ApiAuditSink,
        max_message_chars: int,
    ) -> None:
        if max_message_chars <= 0:
            raise ValueError("max_message_chars must be positive.")

        self._gateway = gateway
        self._audit = audit
        self._max_message_chars = max_message_chars
        self._state = WebSocketState.OPEN

    @property
    def state(self) -> WebSocketState:
        return self._state

    def receive(
        self,
        message: object,
    ) -> WebSocketResult:
        if self._state is WebSocketState.CLOSED:
            return WebSocketResult(
                response=None,
                state=self._state,
                close_reason="Connection is closed.",
            )

        if not isinstance(message, ApiRequest):
            self._close_violation(
                "Invalid WebSocket message contract."
            )
            return WebSocketResult(
                response=None,
                state=self._state,
                close_reason="Protocol violation.",
            )

        estimated_size = (
            len(message.request_id)
            + len(message.client_id)
            + len(message.session_id)
            + len(message.action)
            + sum(
                len(parameter.name) + len(str(parameter.value))
                for parameter in message.payload.parameters
            )
        )

        if estimated_size > self._max_message_chars:
            self._close_violation(
                "WebSocket message size limit exceeded."
            )
            return WebSocketResult(
                response=None,
                state=self._state,
                close_reason="Protocol violation.",
            )

        response = self._gateway.handle(message)

        return WebSocketResult(
            response=response,
            state=self._state,
        )

    def _close_violation(self, reason: str) -> None:
        self._state = WebSocketState.CLOSED
        self._audit.record(
            ApiAuditEvent(
                timestamp=datetime.now(UTC),
                event_type=ApiAuditEventType.WEBSOCKET_VIOLATION,
                request_id=None,
                client_id=None,
                action=None,
                reason=reason,
            )
        )
