"""Central fail-closed authorization boundary."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from interfaces.security import (
    AuditEvent,
    AuditSink,
    AuthorizationDecision,
    AuthorizationResult,
    PermissionChecker,
    PolicyEngine,
    SecurityRequest,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class SecurityAuthorizer:
    """Single authorization entry point for future ORVYN actions."""

    def __init__(
        self,
        policy_engine: PolicyEngine,
        permission_checker: PermissionChecker,
        audit_sink: AuditSink,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._policy_engine = policy_engine
        self._permission_checker = permission_checker
        self._audit_sink = audit_sink
        self._clock = clock

    def authorize(self, request: SecurityRequest) -> AuthorizationResult:
        if not self._request_is_valid(request):
            result = AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Malformed security request; default deny.",
            )
            return self._record_or_deny(request, result)

        try:
            evaluation = self._policy_engine.evaluate(request)
        except Exception:
            result = AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Policy evaluation failed; default deny.",
            )
            return self._record_or_deny(request, result)

        result = self._permission_checker.check(request, evaluation)
        return self._record_or_deny(request, result)

    @staticmethod
    def _request_is_valid(request: Any) -> bool:
        if not isinstance(request, SecurityRequest):
            return False

        if not isinstance(request.request_id, str) or not request.request_id.strip():
            return False

        if not isinstance(request.action_name, str) or not request.action_name.strip():
            return False

        return request.identity is not None

    def _record_or_deny(
        self,
        request: Any,
        result: AuthorizationResult,
    ) -> AuthorizationResult:
        request_id = getattr(request, "request_id", "<invalid>")
        action_name = getattr(request, "action_name", "<invalid>")
        identity = getattr(request, "identity", None)
        principal_id = getattr(identity, "principal_id", "<invalid>")

        event = AuditEvent(
            timestamp=self._clock(),
            request_id=str(request_id),
            principal_id=str(principal_id),
            action_name=str(action_name),
            decision=result.decision,
            reason=result.reason,
        )

        try:
            self._audit_sink.record(event)
        except Exception:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Audit recording failed; default deny.",
            )

        return result
