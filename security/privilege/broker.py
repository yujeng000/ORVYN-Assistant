"""Fail-closed privileged action broker."""

from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime

from interfaces.security import (
    RequestIdentity,
    SecurityRequest,
)
from security.authorizer import SecurityAuthorizer
from security.privilege.approval import (
    PrivilegeApprovalManager,
)
from security.privilege.audit import (
    PrivilegeAuditEvent,
    PrivilegeAuditEventType,
    PrivilegeAuditSink,
)
from security.privilege.contracts import (
    ApprovalCommand,
    PrivilegeRequest,
    PrivilegeResult,
    PrivilegeStatus,
    privilege_request_fingerprint,
)
from security.privilege.executor import (
    PrivilegedExecutionCancelled,
    PrivilegedExecutor,
)
from security.privilege.notifier import ApprovalNotifier
from security.privilege.policy import (
    PrivilegeActionRegistry,
    PrivilegeActorRegistry,
)
from security.privilege.replay import PrivilegeReplayStore
from security.privilege.state import PrivilegeStateStore


def _utc_now() -> datetime:
    return datetime.now(UTC)


class PrivilegeBroker:
    def __init__(
        self,
        *,
        actions: PrivilegeActionRegistry,
        actors: PrivilegeActorRegistry,
        authorizer: SecurityAuthorizer,
        states: PrivilegeStateStore,
        approvals: PrivilegeApprovalManager,
        replay: PrivilegeReplayStore,
        executor: PrivilegedExecutor,
        notifier: ApprovalNotifier,
        audit: PrivilegeAuditSink,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._actions = actions
        self._actors = actors
        self._authorizer = authorizer
        self._states = states
        self._approvals = approvals
        self._replay = replay
        self._executor = executor
        self._notifier = notifier
        self._audit = audit
        self._clock = clock

    def submit(
        self,
        request: object,
        *,
        caller_identity: RequestIdentity,
    ) -> PrivilegeResult:
        now = self._clock()

        if not isinstance(request, PrivilegeRequest):
            return PrivilegeResult(
                request_id="<invalid>",
                status=PrivilegeStatus.DENIED,
                timestamp=now,
                error="Malformed privilege request.",
            )

        fingerprint = privilege_request_fingerprint(request)

        if not self._actors.contains(
            caller_identity.principal_id
        ):
            return self._deny(
                request,
                caller_identity,
                fingerprint,
                "Unknown privilege actor.",
            )

        if request.expires_at <= now:
            return PrivilegeResult(
                request_id=request.request_id,
                status=PrivilegeStatus.EXPIRED,
                timestamp=now,
                error="Privilege request expired.",
            )

        validation_error = self._actions.validate(request)

        if validation_error is not None:
            return self._deny(
                request,
                caller_identity,
                fingerprint,
                validation_error,
            )

        try:
            authorization = self._authorizer.authorize(
                SecurityRequest(
                    request_id=request.request_id,
                    identity=caller_identity,
                    action_name=request.tool_id,
                    approval_id=None,
                )
            )
        except Exception:
            return self._deny(
                request,
                caller_identity,
                fingerprint,
                "Privilege policy failed closed.",
            )

        if not authorization.allowed:
            return self._deny(
                request,
                caller_identity,
                fingerprint,
                "Privilege policy denied request.",
            )

        if not self._replay.claim(
            request_id=request.request_id,
            request_fingerprint=fingerprint,
            expires_at=request.expires_at,
            now=now,
        ):
            return self._deny(
                request,
                caller_identity,
                fingerprint,
                "Duplicate privilege request denied.",
            )

        try:
            self._audit.record(
                self._event(
                    request,
                    caller_identity,
                    fingerprint,
                    PrivilegeAuditEventType.REQUESTED,
                    "Privilege requested.",
                )
            )
        except Exception:
            return PrivilegeResult(
                request_id=request.request_id,
                status=PrivilegeStatus.FAILED,
                timestamp=now,
                error="Privilege audit unavailable.",
            )

        try:
            self._states.create(
                request,
                now=now,
            )
        except Exception:
            return self._deny(
                request,
                caller_identity,
                fingerprint,
                "Privilege state creation failed.",
            )

        if request.approval_required:
            with suppress(Exception):
                self._notifier.notify_pending(request)

            self._record(
                request,
                caller_identity,
                fingerprint,
                PrivilegeAuditEventType.PENDING_APPROVAL,
                "Waiting for explicit user approval.",
            )

            return PrivilegeResult(
                request_id=request.request_id,
                status=PrivilegeStatus.PENDING,
                timestamp=now,
            )

        self._states.transition(
            request.request_id,
            PrivilegeStatus.APPROVED,
            now=now,
        )

        return PrivilegeResult(
            request_id=request.request_id,
            status=PrivilegeStatus.APPROVED,
            timestamp=now,
        )

    def apply_approval(
        self,
        *,
        request_id: str,
        command: ApprovalCommand,
        approver: RequestIdentity,
    ) -> PrivilegeResult:
        state = self._states.get(request_id)

        if state is None:
            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.DENIED,
                timestamp=self._clock(),
                error="Unknown privilege request.",
            )

        try:
            approval = self._approvals.apply(
                request=state.request,
                command=command,
                approver=approver,
            )
        except Exception:
            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.DENIED,
                timestamp=self._clock(),
                error="Privilege approval denied.",
            )

        updated = self._states.get(request_id)

        if updated is None:
            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.FAILED,
                timestamp=self._clock(),
                error="Privilege state unavailable.",
            )

        event_type = (
            PrivilegeAuditEventType.APPROVED
            if updated.status is PrivilegeStatus.APPROVED
            else PrivilegeAuditEventType.DENIED
        )

        self._record(
            state.request,
            approver,
            state.request_fingerprint,
            event_type,
            "Privilege approval decision recorded.",
            approval_id=approval.approval_id,
        )

        return PrivilegeResult(
            request_id=request_id,
            status=updated.status,
            timestamp=self._clock(),
        )

    def revoke(
        self,
        *,
        request_id: str,
        actor: RequestIdentity,
    ) -> PrivilegeResult:
        state = self._states.get(request_id)

        if state is None:
            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.DENIED,
                timestamp=self._clock(),
                error="Unknown privilege request.",
            )

        try:
            approval = self._approvals.revoke(
                request_id,
                actor=actor,
            )
        except Exception:
            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.DENIED,
                timestamp=self._clock(),
                error="Privilege revocation denied.",
            )

        updated = self._states.get(request_id)

        if updated is None:
            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.FAILED,
                timestamp=self._clock(),
                error="Privilege state unavailable.",
            )

        event_type = (
            PrivilegeAuditEventType.CANCELLATION_REQUESTED
            if updated.cancellation_requested
            else PrivilegeAuditEventType.REVOKED
        )

        self._record(
            state.request,
            actor,
            state.request_fingerprint,
            event_type,
            "Privilege approval revoked.",
            approval_id=approval.approval_id,
        )

        return PrivilegeResult(
            request_id=request_id,
            status=updated.status,
            timestamp=self._clock(),
        )

    def execute(
        self,
        *,
        request_id: str,
        caller_identity: RequestIdentity,
    ) -> PrivilegeResult:
        state = self._states.get(request_id)
        now = self._clock()

        if state is None:
            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.DENIED,
                timestamp=now,
                error="Unknown privilege request.",
            )

        request = state.request

        if not self._actors.contains(
            caller_identity.principal_id
        ):
            return self._deny(
                request,
                caller_identity,
                state.request_fingerprint,
                "Unknown privilege actor.",
            )

        if request.expires_at <= now:
            if state.status in {
                PrivilegeStatus.PENDING,
                PrivilegeStatus.APPROVED,
            }:
                self._states.transition(
                    request_id,
                    PrivilegeStatus.EXPIRED,
                    now=now,
                )

            self._record(
                request,
                caller_identity,
                state.request_fingerprint,
                PrivilegeAuditEventType.EXPIRED,
                "Privilege request expired.",
            )

            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.EXPIRED,
                timestamp=now,
                error="Privilege request expired.",
            )

        if privilege_request_fingerprint(request) != (
            state.request_fingerprint
        ):
            return self._deny(
                request,
                caller_identity,
                state.request_fingerprint,
                "Privilege request changed after submission.",
            )

        validation_error = self._actions.validate(request)

        if validation_error is not None:
            return self._deny(
                request,
                caller_identity,
                state.request_fingerprint,
                validation_error,
            )

        try:
            authorization = self._authorizer.authorize(
                SecurityRequest(
                    request_id=request.request_id,
                    identity=caller_identity,
                    action_name=request.tool_id,
                    approval_id=None,
                )
            )
        except Exception:
            return self._deny(
                request,
                caller_identity,
                state.request_fingerprint,
                "Final privilege policy check failed closed.",
            )

        if not authorization.allowed:
            return self._deny(
                request,
                caller_identity,
                state.request_fingerprint,
                "Final privilege policy check denied.",
            )

        approval_id: str | None = None

        if request.approval_required:
            approval_validation = self._approvals.validate(
                request
            )

            if (
                not approval_validation.allowed
                or approval_validation.approval is None
            ):
                updated_state = self._states.get(request_id)

                if (
                    updated_state is not None
                    and updated_state.status
                    is PrivilegeStatus.EXPIRED
                ):
                    self._record(
                        request,
                        caller_identity,
                        state.request_fingerprint,
                        PrivilegeAuditEventType.EXPIRED,
                        "Privilege approval expired.",
                    )

                    return PrivilegeResult(
                        request_id=request_id,
                        status=PrivilegeStatus.EXPIRED,
                        timestamp=now,
                        error=approval_validation.reason,
                    )

                return PrivilegeResult(
                    request_id=request_id,
                    status=PrivilegeStatus.DENIED,
                    timestamp=now,
                    error=approval_validation.reason,
                )

            approval_id = (
                approval_validation.approval.approval_id
            )

        state = self._states.get(request_id)

        if (
            state is None
            or state.status is not PrivilegeStatus.APPROVED
        ):
            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.DENIED,
                timestamp=now,
                error="Privilege request is not approved.",
            )

        try:
            self._audit.record(
                self._event(
                    request,
                    caller_identity,
                    state.request_fingerprint,
                    PrivilegeAuditEventType.EXECUTION_STARTED,
                    "Scoped privileged execution starting.",
                    approval_id=approval_id,
                )
            )
        except Exception:
            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.FAILED,
                timestamp=now,
                error="Privilege audit unavailable.",
            )

        if approval_id is not None:
            try:
                self._approvals.consume(approval_id)
            except Exception:
                return PrivilegeResult(
                    request_id=request_id,
                    status=PrivilegeStatus.DENIED,
                    timestamp=now,
                    error="Privilege approval already consumed.",
                )

        self._states.transition(
            request_id,
            PrivilegeStatus.EXECUTING,
            now=now,
        )

        try:
            output = self._executor.execute(
                request,
                cancellation_requested=lambda: (
                    self._cancellation_requested(request_id)
                ),
            )
        except PrivilegedExecutionCancelled:
            self._states.transition(
                request_id,
                PrivilegeStatus.FAILED,
                now=self._clock(),
            )

            self._record(
                request,
                caller_identity,
                state.request_fingerprint,
                PrivilegeAuditEventType.EXECUTION_FAILED,
                "Privileged execution cancelled safely.",
                approval_id=approval_id,
            )

            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.FAILED,
                timestamp=self._clock(),
                error="Privileged execution cancelled.",
            )
        except Exception:
            self._states.transition(
                request_id,
                PrivilegeStatus.FAILED,
                now=self._clock(),
            )

            self._record(
                request,
                caller_identity,
                state.request_fingerprint,
                PrivilegeAuditEventType.EXECUTION_FAILED,
                "Privileged execution failed safely.",
                approval_id=approval_id,
            )

            return PrivilegeResult(
                request_id=request_id,
                status=PrivilegeStatus.FAILED,
                timestamp=self._clock(),
                error="Privileged execution failed safely.",
            )

        self._states.transition(
            request_id,
            PrivilegeStatus.COMPLETED,
            now=self._clock(),
        )

        self._record(
            request,
            caller_identity,
            state.request_fingerprint,
            PrivilegeAuditEventType.EXECUTION_SUCCEEDED,
            "Mock scoped privileged execution completed.",
            approval_id=approval_id,
        )

        return PrivilegeResult(
            request_id=request_id,
            status=PrivilegeStatus.COMPLETED,
            timestamp=self._clock(),
            output=output,
        )

    def _cancellation_requested(
        self,
        request_id: str,
    ) -> bool:
        state = self._states.get(request_id)
        return bool(
            state is not None
            and state.cancellation_requested
        )

    def _deny(
        self,
        request: PrivilegeRequest,
        actor: RequestIdentity,
        fingerprint: str,
        reason: str,
    ) -> PrivilegeResult:
        self._record(
            request,
            actor,
            fingerprint,
            PrivilegeAuditEventType.POLICY_DENIED,
            reason,
        )

        return PrivilegeResult(
            request_id=request.request_id,
            status=PrivilegeStatus.DENIED,
            timestamp=self._clock(),
            error=reason,
        )

    def _record(
        self,
        request: PrivilegeRequest,
        actor: RequestIdentity,
        fingerprint: str,
        event_type: PrivilegeAuditEventType,
        reason: str,
        *,
        approval_id: str | None = None,
    ) -> None:
        with suppress(Exception):
            self._audit.record(
                self._event(
                    request,
                    actor,
                    fingerprint,
                    event_type,
                    reason,
                    approval_id=approval_id,
                )
            )

    def _event(
        self,
        request: PrivilegeRequest,
        actor: RequestIdentity,
        fingerprint: str,
        event_type: PrivilegeAuditEventType,
        reason: str,
        *,
        approval_id: str | None = None,
    ) -> PrivilegeAuditEvent:
        return PrivilegeAuditEvent(
            timestamp=self._clock(),
            event_type=event_type,
            request_id=request.request_id,
            actor_id=actor.principal_id,
            controller_id=request.controller_id,
            agent_id=request.agent_id,
            tool_id=request.tool_id,
            capability=request.requested_capability,
            target=request.target,
            risk_level=request.risk_level,
            request_fingerprint=fingerprint,
            reason=reason,
            approval_id=approval_id,
        )
