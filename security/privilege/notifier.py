"""Approval notification abstraction."""

from typing import Protocol

from security.privilege.contracts import PrivilegeRequest


class ApprovalNotifier(Protocol):
    def notify_pending(
        self,
        request: PrivilegeRequest,
    ) -> None:
        ...


class NullApprovalNotifier:
    def notify_pending(
        self,
        request: PrivilegeRequest,
    ) -> None:
        return
