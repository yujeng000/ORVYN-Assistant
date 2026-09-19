"""Fail-closed secure controller API gateway."""

from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime

from controller_api.audit import (
    ApiAuditEvent,
    ApiAuditEventType,
    ApiAuditSink,
)
from controller_api.contracts import (
    ApiErrorCode,
    ApiRequest,
    ApiResponse,
    ApiStatus,
)
from controller_api.rate_limit import FixedWindowRateLimiter
from controller_api.sessions import SessionManager
from controller_api.tools import (
    ApiToolContext,
    ApiToolRegistry,
)
from interfaces.security import (
    IdentityType,
    RequestIdentity,
    SecurityRequest,
)
from security.authorizer import SecurityAuthorizer


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ControllerApiGateway:
    def __init__(
        self,
        *,
        sessions: SessionManager,
        authorizer: SecurityAuthorizer,
        tools: ApiToolRegistry,
        rate_limiter: FixedWindowRateLimiter,
        audit: ApiAuditSink,
        max_request_chars: int,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if max_request_chars <= 0:
            raise ValueError("max_request_chars must be positive.")

        self._sessions = sessions
        self._authorizer = authorizer
        self._tools = tools
        self._rate_limiter = rate_limiter
        self._audit = audit
        self._max_request_chars = max_request_chars
        self._clock = clock

    def handle(self, request: object) -> ApiResponse:
        if not isinstance(request, ApiRequest):
            return self._safe_error(
                request_id="<invalid>",
                code=ApiErrorCode.INVALID_REQUEST,
                event_type=ApiAuditEventType.MALFORMED_REQUEST,
                reason="Malformed API request.",
            )

        if self._request_size(request) > self._max_request_chars:
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.INVALID_REQUEST,
                event_type=ApiAuditEventType.MALFORMED_REQUEST,
                reason="Request exceeds configured size limit.",
            )

        client = self._sessions.validate(
            session_id=request.session_id,
            client_id=request.client_id,
        )

        if client is None:
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.AUTHENTICATION_FAILED,
                event_type=ApiAuditEventType.AUTH_FAILURE,
                reason="Authentication failed.",
            )

        if not self._rate_limiter.allow(client.client_id):
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.RATE_LIMITED,
                event_type=ApiAuditEventType.RATE_LIMITED,
                reason="Request rate limit exceeded.",
                status=ApiStatus.RATE_LIMITED,
            )

        tool = self._tools.get(request.action)

        if tool is None:
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.AUTHORIZATION_DENIED,
                event_type=ApiAuditEventType.REQUEST_DENIED,
                reason="Action is not registered.",
            )

        identity = RequestIdentity(
            principal_id=client.client_id,
            identity_type=IdentityType.SERVICE,
            permission_level=client.permission_level,
        )

        try:
            authorization = self._authorizer.authorize(
                SecurityRequest(
                    request_id=request.request_id,
                    identity=identity,
                    action_name=request.action,
                )
            )
        except Exception:
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.POLICY_DENIED,
                event_type=ApiAuditEventType.REQUEST_DENIED,
                reason="Authorization failed closed.",
            )

        if not authorization.allowed:
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.AUTHORIZATION_DENIED,
                event_type=ApiAuditEventType.REQUEST_DENIED,
                reason="Request denied by authorization policy.",
            )

        try:
            result = tool.execute(
                request.payload,
                context=ApiToolContext(
                    request_id=request.request_id,
                    client_id=client.client_id,
                    session_id=request.session_id,
                    identity=identity,
                ),
            )
        except Exception:
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.INTERNAL_ERROR,
                event_type=ApiAuditEventType.INTERNAL_FAILURE,
                reason="Request processing failed safely.",
                status=ApiStatus.ERROR,
            )

        self._record(
            ApiAuditEvent(
                timestamp=self._clock(),
                event_type=ApiAuditEventType.REQUEST_ALLOWED,
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                reason="Request authorized and completed.",
            )
        )

        return ApiResponse(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            status=ApiStatus.SUCCESS,
            timestamp=self._clock(),
            result=result,
        )

    def _safe_error(
        self,
        *,
        request_id: str,
        code: ApiErrorCode,
        event_type: ApiAuditEventType,
        reason: str,
        client_id: str | None = None,
        action: str | None = None,
        status: ApiStatus = ApiStatus.DENIED,
    ) -> ApiResponse:
        self._record(
            ApiAuditEvent(
                timestamp=self._clock(),
                event_type=event_type,
                request_id=request_id,
                client_id=client_id,
                action=action,
                reason=reason,
            )
        )

        return ApiResponse(
            protocol_version="1.0",
            request_id=request_id,
            status=status,
            timestamp=self._clock(),
            error_code=code,
            error_message=reason,
        )

    def _record(self, event: ApiAuditEvent) -> None:
        with suppress(Exception):
            self._audit.record(event)

    @staticmethod
    def _request_size(request: ApiRequest) -> int:
        total = (
            len(request.protocol_version)
            + len(request.request_id)
            + len(request.client_id)
            + len(request.session_id)
            + len(request.action)
        )

        for parameter in request.payload.parameters:
            total += len(parameter.name)
            total += len(str(parameter.value))

        return total
