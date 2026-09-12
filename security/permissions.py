"""Fail-closed permission enforcement."""

from collections.abc import Callable
from datetime import UTC, datetime

from interfaces.security import (
    ApprovalStore,
    AuthorizationDecision,
    AuthorizationResult,
    IdentityType,
    PolicyDecision,
    PolicyEvaluation,
    SecurityRequest,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class StrictPermissionChecker:
    """Permission checker that defaults to DENY on uncertainty."""

    def __init__(
        self,
        approval_store: ApprovalStore,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._approval_store = approval_store
        self._clock = clock

    def check(
        self,
        request: SecurityRequest,
        evaluation: PolicyEvaluation,
    ) -> AuthorizationResult:
        try:
            return self._check(request, evaluation)
        except Exception:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Permission check failed; default deny.",
            )

    def _check(
        self,
        request: SecurityRequest,
        evaluation: PolicyEvaluation,
    ) -> AuthorizationResult:
        if evaluation.decision is PolicyDecision.DENY:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason=evaluation.reason,
            )

        if evaluation.decision is PolicyDecision.ALLOW:
            if request.identity.permission_level < evaluation.required_permission:
                return AuthorizationResult(
                    decision=AuthorizationDecision.DENY,
                    reason="Insufficient permission level.",
                )

            return AuthorizationResult(
                decision=AuthorizationDecision.ALLOW,
                reason="Policy and permission checks passed.",
            )

        if evaluation.decision is not PolicyDecision.REQUIRE_APPROVAL:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Unrecognized policy decision; default deny.",
            )

        if request.approval_id is None:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Explicit approval is required.",
            )

        approval = self._approval_store.get(request.approval_id)

        if approval is None:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Approval is missing or unknown.",
            )

        if approval.request_id != request.request_id:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Approval does not match request.",
            )

        if approval.action_name != request.action_name:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Approval does not match action.",
            )

        if approval.approver_type is not IdentityType.USER:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Approval must originate from a user identity.",
            )

        if approval.approved_by == request.identity.principal_id:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="A principal cannot approve its own sensitive request.",
            )

        if approval.granted_permission < evaluation.required_permission:
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Approval does not grant sufficient permission.",
            )

        if approval.expires_at <= self._clock():
            return AuthorizationResult(
                decision=AuthorizationDecision.DENY,
                reason="Approval has expired.",
            )

        return AuthorizationResult(
            decision=AuthorizationDecision.ALLOW,
            reason="Valid explicit approval verified.",
        )
