"""Remote-channel adapter into the existing Privilege Broker."""

from dataclasses import dataclass
from enum import StrEnum
from hmac import compare_digest
from typing import Protocol

from channels.base.approvals import (
    RemoteApprovalBindingStore,
)
from channels.base.contracts import (
    AuthorizedController,
    RemoteApprovalCommand,
    RemoteApprovalDecision,
)
from channels.base.identity import ControllerRegistry
from channels.base.sessions import RemoteSessionManager
from interfaces.security import (
    IdentityType,
    RequestIdentity,
)
from security.privilege.contracts import (
    ApprovalCommand,
    ApprovalDecision,
    PrivilegeRequest,
    PrivilegeResult,
    PrivilegeStatus,
)


class PrivilegeStateView(Protocol):
    request: PrivilegeRequest
    request_fingerprint: str
    status: PrivilegeStatus


class PrivilegeStateLookup(Protocol):
    def get(
        self,
        request_id: str,
    ) -> PrivilegeStateView | None:
        ...


class RemoteApprovalBroker(Protocol):
    def apply_approval(
        self,
        *,
        request_id: str,
        command: ApprovalCommand,
        approver: RequestIdentity,
    ) -> PrivilegeResult:
        ...

    def execute(
        self,
        *,
        request_id: str,
        caller_identity: RequestIdentity,
    ) -> PrivilegeResult:
        ...


class RemotePrivilegeApprovalStatus(StrEnum):
    APPLIED = "applied"
    EXECUTED = "executed"
    DENIED = "denied"
    EXPIRED = "expired"


@dataclass(frozen=True, slots=True)
class RemotePrivilegeApprovalResult:
    request_id: str
    status: RemotePrivilegeApprovalStatus
    privilege_status: PrivilegeStatus | None
    error: str | None = None


class RemotePrivilegeApprovalService:
    """Validate remote identity/session before calling Phase 10 broker."""

    def __init__(
        self,
        *,
        controllers: ControllerRegistry,
        sessions: RemoteSessionManager,
        states: PrivilegeStateLookup,
        broker: RemoteApprovalBroker,
        bindings: RemoteApprovalBindingStore,
    ) -> None:
        self._controllers = controllers
        self._sessions = sessions
        self._states = states
        self._broker = broker
        self._bindings = bindings

    def apply(
        self,
        *,
        command: RemoteApprovalCommand,
        session_id: str,
    ) -> RemotePrivilegeApprovalResult:
        controller = self._controllers.get(
            command.controller_id
        )

        if controller is None:
            return self._deny(
                command,
                "Unknown controller.",
            )

        if not self._controller_matches(
            controller,
            command,
        ):
            return self._deny(
                command,
                "Controller/channel/sender binding mismatch.",
            )

        session = self._sessions.validate(
            session_id=session_id,
            controller_id=command.controller_id,
            channel=command.channel,
        )

        if session is None:
            return self._deny(
                command,
                "Remote approval session denied.",
            )

        now = command.timestamp

        if command.expires_at <= now:
            return RemotePrivilegeApprovalResult(
                request_id=command.request_id,
                status=RemotePrivilegeApprovalStatus.EXPIRED,
                privilege_status=PrivilegeStatus.EXPIRED,
                error="Remote approval expired.",
            )

        state = self._states.get(
            command.request_id
        )

        if state is None:
            return self._deny(
                command,
                "Unknown privilege request.",
            )

        if state.status is not PrivilegeStatus.PENDING:
            return self._deny(
                command,
                "Privilege request is not pending.",
            )

        if state.request.controller_id != command.controller_id:
            return self._deny(
                command,
                "Privilege request controller mismatch.",
            )

        if state.request.expires_at <= now:
            return RemotePrivilegeApprovalResult(
                request_id=command.request_id,
                status=RemotePrivilegeApprovalStatus.EXPIRED,
                privilege_status=PrivilegeStatus.EXPIRED,
                error="Privilege request expired.",
            )

        if not compare_digest(
            state.request_fingerprint,
            command.request_fingerprint,
        ):
            return self._deny(
                command,
                "Privilege request fingerprint mismatch.",
            )

        decision = (
            ApprovalDecision.ALLOW_ONCE
            if command.decision
            is RemoteApprovalDecision.APPROVE
            else ApprovalDecision.DENY
        )

        approval = ApprovalCommand(
            request_id=command.request_id,
            request_fingerprint=(
                command.request_fingerprint
            ),
            approver_id=command.controller_id,
            decision=decision,
            timestamp=now,
            expires_at=(
                state.request.expires_at
                if decision
                is ApprovalDecision.ALLOW_ONCE
                else None
            ),
        )

        approver = RequestIdentity(
            principal_id=controller.controller_id,
            identity_type=IdentityType.USER,
            permission_level=controller.permission_level,
        )

        result = self._broker.apply_approval(
            request_id=command.request_id,
            command=approval,
            approver=approver,
        )

        if result.status not in {
            PrivilegeStatus.APPROVED,
            PrivilegeStatus.DENIED,
        }:
            return self._deny(
                command,
                result.error
                or "Privilege approval was not accepted.",
                privilege_status=result.status,
            )

        self._bindings.consume(
            command.request_id
        )

        return RemotePrivilegeApprovalResult(
            request_id=command.request_id,
            status=RemotePrivilegeApprovalStatus.APPLIED,
            privilege_status=result.status,
        )

    def apply_and_execute(
        self,
        *,
        command: RemoteApprovalCommand,
        session_id: str,
    ) -> RemotePrivilegeApprovalResult:
        approval_result = self.apply(
            command=command,
            session_id=session_id,
        )

        if (
            approval_result.status
            is not RemotePrivilegeApprovalStatus.APPLIED
            or approval_result.privilege_status
            is not PrivilegeStatus.APPROVED
        ):
            return approval_result

        controller = self._controllers.get(
            command.controller_id
        )

        if controller is None:
            return self._deny(
                command,
                "Controller disappeared before execution.",
            )

        session = self._sessions.validate(
            session_id=session_id,
            controller_id=controller.controller_id,
            channel=command.channel,
        )

        if session is None:
            return self._deny(
                command,
                "Remote session invalid before execution.",
            )

        caller = RequestIdentity(
            principal_id=controller.controller_id,
            identity_type=IdentityType.USER,
            permission_level=controller.permission_level,
        )

        result = self._broker.execute(
            request_id=command.request_id,
            caller_identity=caller,
        )

        if result.status is PrivilegeStatus.COMPLETED:
            return RemotePrivilegeApprovalResult(
                request_id=command.request_id,
                status=RemotePrivilegeApprovalStatus.EXECUTED,
                privilege_status=result.status,
            )

        if result.status is PrivilegeStatus.EXPIRED:
            return RemotePrivilegeApprovalResult(
                request_id=command.request_id,
                status=RemotePrivilegeApprovalStatus.EXPIRED,
                privilege_status=result.status,
                error=result.error,
            )

        return RemotePrivilegeApprovalResult(
            request_id=command.request_id,
            status=RemotePrivilegeApprovalStatus.DENIED,
            privilege_status=result.status,
            error=(
                result.error
                or "Scoped privilege execution failed."
            ),
        )

    @staticmethod
    def _controller_matches(
        controller: AuthorizedController,
        command: RemoteApprovalCommand,
    ) -> bool:
        return (
            controller.channel is command.channel
            and controller.external_sender_id
            == command.external_sender_id
        )

    @staticmethod
    def _deny(
        command: RemoteApprovalCommand,
        reason: str,
        *,
        privilege_status: PrivilegeStatus | None = None,
    ) -> RemotePrivilegeApprovalResult:
        return RemotePrivilegeApprovalResult(
            request_id=command.request_id,
            status=RemotePrivilegeApprovalStatus.DENIED,
            privilege_status=privilege_status,
            error=reason,
        )
