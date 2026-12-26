"""Fail-closed secure controller API gateway."""

import threading
from collections import OrderedDict
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Protocol

from controller_api.audit import (
    ApiAuditEvent,
    ApiAuditEventType,
    ApiAuditSink,
)
from controller_api.auth import ClientRecord
from controller_api.contracts import (
    ApiErrorCode,
    ApiRequest,
    ApiResponse,
    ApiStatus,
)
from controller_api.rate_limit import FixedWindowRateLimiter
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


class ApiSessionValidator(Protocol):
    """Session lookup boundary.

    Implementations must only return a client for a session that was
    authenticated by the owning transport (for the APK backend, a
    verified access token whose hash is the session identifier).
    """

    def validate(
        self,
        *,
        session_id: str,
        client_id: str,
    ) -> ClientRecord | None:
        ...


class ApiReplayGuard(Protocol):
    """Claim a request ID once per client; False means replay."""

    def claim(
        self,
        *,
        client_id: str,
        request_id: str,
        action: str,
    ) -> bool:
        ...


class InMemoryApiReplayGuard:
    """Bounded in-process replay guard (default for legacy callers)."""

    def __init__(
        self,
        *,
        ttl: timedelta = timedelta(hours=1),
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._ttl = ttl
        self._clock = clock
        self._lock = threading.Lock()
        self._claims: OrderedDict[tuple[str, str], datetime] = (
            OrderedDict()
        )
        self._max_claims = 10_000

    def claim(
        self,
        *,
        client_id: str,
        request_id: str,
        action: str,
    ) -> bool:
        _ = action
        now = self._clock()
        with self._lock:
            expired = [
                key
                for key, expiry in self._claims.items()
                if expiry <= now
            ]
            for key in expired:
                self._claims.pop(key, None)
            key = (client_id, request_id)
            if key in self._claims:
                return False
            if len(self._claims) >= self._max_claims:
                # Fail closed rather than evicting a live claim
                # and re-enabling its replay.
                return False
            self._claims[key] = now + self._ttl
            return True


class ControllerApiGateway:
    def __init__(
        self,
        *,
        sessions: ApiSessionValidator,
        authorizer: SecurityAuthorizer,
        tools: ApiToolRegistry,
        rate_limiter: FixedWindowRateLimiter,
        audit: ApiAuditSink,
        max_request_chars: int,
        clock: Callable[[], datetime] = _utc_now,
        identity_type: IdentityType = IdentityType.SERVICE,
        allowed_protocol_versions: tuple[str, ...] = ("1.0",),
        max_timestamp_age: timedelta = timedelta(minutes=5),
        future_skew: timedelta = timedelta(seconds=60),
        replay_guard: ApiReplayGuard | None = None,
        principal_id_prefix: str = "",
    ) -> None:
        if max_request_chars <= 0:
            raise ValueError("max_request_chars must be positive.")
        if not allowed_protocol_versions:
            raise ValueError("allowed_protocol_versions must not be empty.")
        if max_timestamp_age <= timedelta(0):
            raise ValueError("max_timestamp_age must be positive.")
        if future_skew < timedelta(0):
            raise ValueError("future_skew must not be negative.")

        self._sessions = sessions
        self._authorizer = authorizer
        self._tools = tools
        self._rate_limiter = rate_limiter
        self._audit = audit
        self._max_request_chars = max_request_chars
        self._clock = clock
        self._identity_type = identity_type
        self._allowed_protocol_versions = allowed_protocol_versions
        self._max_timestamp_age = max_timestamp_age
        self._future_skew = future_skew
        self._replay_guard = replay_guard or InMemoryApiReplayGuard(
            clock=clock
        )
        self._principal_id_prefix = principal_id_prefix
        self._audit_sample_lock = threading.Lock()
        self._audit_sample: OrderedDict[
            tuple[str, str], tuple[datetime, int]
        ] = OrderedDict()
        self._audit_sample_global: tuple[datetime, int] | None = None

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

        if request.protocol_version not in self._allowed_protocol_versions:
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.INVALID_REQUEST,
                event_type=ApiAuditEventType.MALFORMED_REQUEST,
                reason="Unsupported protocol version.",
            )

        now = self._clock()

        if (
            request.timestamp < now - self._max_timestamp_age
            or request.timestamp > now + self._future_skew
        ):
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.INVALID_REQUEST,
                event_type=ApiAuditEventType.MALFORMED_REQUEST,
                reason="Request timestamp is outside the accepted window.",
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

        # Rate limit before the replay claim: a flood must not
        # grow replay storage (or audit) per rejected request.
        if not self._rate_limiter.allow(client.client_id):
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.RATE_LIMITED,
                event_type=ApiAuditEventType.RATE_LIMITED,
                reason="Request rate limit exceeded.",
                status=ApiStatus.RATE_LIMITED,
                sample_audit=True,
            )

        try:
            replay_ok = self._replay_guard.claim(
                client_id=client.client_id,
                request_id=request.request_id,
                action=request.action,
            )
        except Exception:
            replay_ok = False

        if not replay_ok:
            return self._safe_error(
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                code=ApiErrorCode.INVALID_REQUEST,
                event_type=ApiAuditEventType.REQUEST_DENIED,
                reason="Request replay detected.",
                sample_audit=True,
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
            principal_id=(
                f"{self._principal_id_prefix}{client.client_id}"
            ),
            identity_type=self._identity_type,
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

        if not self._record(
            ApiAuditEvent(
                timestamp=self._clock(),
                event_type=ApiAuditEventType.REQUEST_ALLOWED,
                request_id=request.request_id,
                client_id=request.client_id,
                action=request.action,
                reason="Request authorized and completed.",
            )
        ):
            return ApiResponse(
                protocol_version=request.protocol_version,
                request_id=request.request_id,
                status=ApiStatus.ERROR,
                timestamp=self._clock(),
                error_code=ApiErrorCode.INTERNAL_ERROR,
                error_message="Audit recording failed; result withheld.",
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
        sample_audit: bool = False,
    ) -> ApiResponse:
        if sample_audit and not self._audit_sample_allows(
            client_id or "", event_type.value
        ):
            return ApiResponse(
                protocol_version="1.0",
                request_id=request_id,
                status=status,
                timestamp=self._clock(),
                error_code=code,
                error_message=reason,
            )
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

    def _audit_sample_allows(
        self, client_id: str, event_type: str
    ) -> bool:
        """Bounded sampling for flood-prone denial audit events."""

        now = self._clock()
        window = timedelta(minutes=1)
        with self._audit_sample_lock:
            global_start, global_count = (
                self._audit_sample_global or (now, 0)
            )
            if global_start + window <= now:
                global_start, global_count = now, 0
            if global_count >= 60:
                self._audit_sample_global = (
                    global_start,
                    global_count,
                )
                return False
            key = (client_id, event_type)
            start, count = self._audit_sample.get(key, (now, 0))
            if start + window <= now:
                start, count = now, 0
            if count >= 3:
                self._audit_sample[key] = (start, count)
                self._audit_sample.move_to_end(key)
                return False
            if key not in self._audit_sample:
                while len(self._audit_sample) >= 1024:
                    victim = next(
                        (
                            candidate
                            for candidate, (candidate_start, _)
                            in self._audit_sample.items()
                            if candidate_start + window <= now
                        ),
                        None,
                    )
                    if victim is None:
                        victim = next(iter(self._audit_sample))
                    self._audit_sample.pop(victim, None)
            self._audit_sample[key] = (start, count + 1)
            self._audit_sample.move_to_end(key)
            self._audit_sample_global = (
                global_start,
                global_count + 1,
            )
            return True

    def _record(self, event: ApiAuditEvent) -> bool:
        try:
            self._audit.record(event)
        except Exception:
            return False
        return True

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
