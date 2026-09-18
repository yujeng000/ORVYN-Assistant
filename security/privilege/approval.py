"""One-shot privileged approval manager."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from interfaces.security import (
    IdentityType,
    RequestIdentity,
)
from security.privilege.contracts import (
    ApprovalCommand,
    ApprovalDecision,
    ApprovalStatus,
    PrivilegeRequest,
    PrivilegeStatus,
    privilege_request_fingerprint,
)
from security.privilege.state import PrivilegeStateStore


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class PrivilegeApprovalRecord:
    approval_id: str
    request_id: str
    request_fingerprint: str
    approver_id: str
    capability: str
    target: str
    decision: ApprovalDecision
    status: ApprovalStatus
    created_at: datetime
    expires_at: datetime | None
    consumed_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class ApprovalValidation:
    allowed: bool
    reason: str
    approval: PrivilegeApprovalRecord | None = None


class PrivilegeApprovalManager:
    def __init__(
        self,
        *,
        states: PrivilegeStateStore,
        clock: Callable[[], datetime] = _utc_now,
        id_factory: Callable[[], str],
    ) -> None:
        self._states = states
        self._clock = clock
        self._id_factory = id_factory
        self._records: dict[
            str,
            PrivilegeApprovalRecord,
        ] = {}
        self._by_request: dict[str, str] = {}

    def apply(
        self,
        *,
        request: PrivilegeRequest,
        command: ApprovalCommand,
        approver: RequestIdentity,
    ) -> PrivilegeApprovalRecord:
        state = self._states.get(request.request_id)

        if state is None:
            raise KeyError("unknown privilege request.")

        if state.status is not PrivilegeStatus.PENDING:
            raise ValueError(
                "privilege request is not pending."
            )

        if command.request_id != request.request_id:
            raise ValueError(
                "approval request_id mismatch."
            )

        if (
            command.request_fingerprint
            != state.request_fingerprint
        ):
            raise ValueError(
                "approval request fingerprint mismatch."
            )

        if command.approver_id != approver.principal_id:
            raise ValueError(
                "approval identity mismatch."
            )

        if approver.identity_type is IdentityType.AI_PROVIDER:
            raise ValueError(
                "AI providers cannot approve privilege."
            )

        if privilege_request_fingerprint(request) != (
            state.request_fingerprint
        ):
            raise ValueError(
                "privilege request fingerprint mismatch."
            )

        now = self._clock()

        if request.expires_at <= now:
            self._states.transition(
                request.request_id,
                PrivilegeStatus.EXPIRED,
                now=now,
            )
            raise ValueError(
                "privilege request expired."
            )

        if command.decision is ApprovalDecision.ALLOW_FOR_DURATION:
            raise ValueError(
                "duration approvals are not enabled in PHASE 10."
            )

        approval_id = self._id_factory()

        if not approval_id.strip():
            raise ValueError(
                "approval_id must not be empty."
            )

        if command.decision is ApprovalDecision.DENY:
            record = PrivilegeApprovalRecord(
                approval_id=approval_id,
                request_id=request.request_id,
                request_fingerprint=state.request_fingerprint,
                approver_id=approver.principal_id,
                capability=request.requested_capability,
                target=request.target,
                decision=command.decision,
                status=ApprovalStatus.DENIED,
                created_at=now,
                expires_at=None,
            )

            self._records[approval_id] = record
            self._by_request[request.request_id] = approval_id

            self._states.transition(
                request.request_id,
                PrivilegeStatus.DENIED,
                now=now,
            )

            return record

        expires_at = command.expires_at

        if expires_at is None:
            raise ValueError(
                "ALLOW_ONCE approval requires expiration."
            )

        if expires_at <= now:
            raise ValueError(
                "approval expiration must be in the future."
            )

        if expires_at > request.expires_at:
            raise ValueError(
                "approval cannot outlive privilege request."
            )

        record = PrivilegeApprovalRecord(
            approval_id=approval_id,
            request_id=request.request_id,
            request_fingerprint=state.request_fingerprint,
            approver_id=approver.principal_id,
            capability=request.requested_capability,
            target=request.target,
            decision=command.decision,
            status=ApprovalStatus.ACTIVE,
            created_at=now,
            expires_at=expires_at,
        )

        self._records[approval_id] = record
        self._by_request[request.request_id] = approval_id

        self._states.transition(
            request.request_id,
            PrivilegeStatus.APPROVED,
            now=now,
        )

        return record

    def validate(
        self,
        request: PrivilegeRequest,
    ) -> ApprovalValidation:
        approval_id = self._by_request.get(
            request.request_id
        )

        if approval_id is None:
            return ApprovalValidation(
                allowed=False,
                reason="No privilege approval exists.",
            )

        record = self._records[approval_id]
        now = self._clock()

        if record.status is not ApprovalStatus.ACTIVE:
            return ApprovalValidation(
                allowed=False,
                reason="Privilege approval is not active.",
            )

        if (
            record.expires_at is None
            or record.expires_at <= now
        ):
            self._records[approval_id] = replace(
                record,
                status=ApprovalStatus.EXPIRED,
            )

            state = self._states.get(request.request_id)

            if (
                state is not None
                and state.status is PrivilegeStatus.APPROVED
            ):
                self._states.transition(
                    request.request_id,
                    PrivilegeStatus.EXPIRED,
                    now=now,
                )

            return ApprovalValidation(
                allowed=False,
                reason="Privilege approval expired.",
            )

        fingerprint = privilege_request_fingerprint(request)

        if fingerprint != record.request_fingerprint:
            return ApprovalValidation(
                allowed=False,
                reason="Privilege approval fingerprint mismatch.",
            )

        if record.capability != request.requested_capability:
            return ApprovalValidation(
                allowed=False,
                reason="Privilege approval capability mismatch.",
            )

        if record.target != request.target:
            return ApprovalValidation(
                allowed=False,
                reason="Privilege approval target mismatch.",
            )

        return ApprovalValidation(
            allowed=True,
            reason="One-shot privilege approval valid.",
            approval=record,
        )

    def consume(
        self,
        approval_id: str,
    ) -> PrivilegeApprovalRecord:
        record = self._records.get(approval_id)

        if record is None:
            raise KeyError("unknown privilege approval.")

        if record.status is not ApprovalStatus.ACTIVE:
            raise ValueError(
                "privilege approval cannot be consumed."
            )

        updated = replace(
            record,
            status=ApprovalStatus.CONSUMED,
            consumed_at=self._clock(),
        )

        self._records[approval_id] = updated
        return updated

    def revoke(
        self,
        request_id: str,
        *,
        actor: RequestIdentity,
    ) -> PrivilegeApprovalRecord:
        if actor.identity_type is IdentityType.AI_PROVIDER:
            raise ValueError(
                "AI providers cannot revoke/modify approvals."
            )

        approval_id = self._by_request.get(request_id)

        if approval_id is None:
            raise KeyError("no approval for privilege request.")

        record = self._records[approval_id]
        state = self._states.get(request_id)

        if state is None:
            raise KeyError("unknown privilege request.")

        if state.status is PrivilegeStatus.EXECUTING:
            if record.status is not ApprovalStatus.CONSUMED:
                raise ValueError(
                    "executing request has invalid approval state."
                )
        elif state.status in {
            PrivilegeStatus.PENDING,
            PrivilegeStatus.APPROVED,
        }:
            if record.status is not ApprovalStatus.ACTIVE:
                raise ValueError(
                    "approval is not active."
                )
        else:
            raise ValueError(
                "privilege request can no longer be revoked."
            )

        updated = replace(
            record,
            status=ApprovalStatus.REVOKED,
        )
        self._records[approval_id] = updated

        self._states.request_revocation(
            request_id,
            now=self._clock(),
        )

        return updated
