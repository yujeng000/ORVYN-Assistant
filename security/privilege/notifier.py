"""Approval notification abstraction."""

from typing import Protocol

from security.privilege.contracts import PrivilegeRequest


class ApprovalNotifier(Protocol):
    def notify_pending(
        self,
        request: PrivilegeRequest,
    ) -> None:
        ...


class PendingApprovalInbox(Protocol):
    def pending_requests(
        self,
    ) -> tuple[PrivilegeRequest, ...]:
        ...


class NullApprovalNotifier:
    def notify_pending(
        self,
        request: PrivilegeRequest,
    ) -> None:
        return


class InMemoryApprovalInbox:
    """Bounded-process inbox for pending privilege approval metadata.

    This is not an authorization authority. PrivilegeStateStore remains
    authoritative for the current request state.
    """

    def __init__(self) -> None:
        self._requests: dict[str, PrivilegeRequest] = {}

    def notify_pending(
        self,
        request: PrivilegeRequest,
    ) -> None:
        existing = self._requests.get(request.request_id)

        if existing is not None and existing != request:
            raise ValueError(
                "pending approval request_id collision."
            )

        self._requests[request.request_id] = request

    def pending_requests(
        self,
    ) -> tuple[PrivilegeRequest, ...]:
        return tuple(self._requests.values())
