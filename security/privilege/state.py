"""Strict state machine for privileged requests."""

from dataclasses import dataclass, replace
from datetime import datetime

from security.privilege.contracts import (
    PrivilegeRequest,
    PrivilegeStatus,
    privilege_request_fingerprint,
)


@dataclass(frozen=True, slots=True)
class PrivilegeStateRecord:
    request: PrivilegeRequest
    request_fingerprint: str
    status: PrivilegeStatus
    updated_at: datetime
    cancellation_requested: bool = False


_ALLOWED_TRANSITIONS: dict[
    PrivilegeStatus,
    frozenset[PrivilegeStatus],
] = {
    PrivilegeStatus.PENDING: frozenset(
        {
            PrivilegeStatus.APPROVED,
            PrivilegeStatus.DENIED,
            PrivilegeStatus.EXPIRED,
            PrivilegeStatus.REVOKED,
        }
    ),
    PrivilegeStatus.APPROVED: frozenset(
        {
            PrivilegeStatus.EXECUTING,
            PrivilegeStatus.EXPIRED,
            PrivilegeStatus.REVOKED,
        }
    ),
    PrivilegeStatus.EXECUTING: frozenset(
        {
            PrivilegeStatus.COMPLETED,
            PrivilegeStatus.FAILED,
        }
    ),
    PrivilegeStatus.DENIED: frozenset(),
    PrivilegeStatus.EXPIRED: frozenset(),
    PrivilegeStatus.COMPLETED: frozenset(),
    PrivilegeStatus.FAILED: frozenset(),
    PrivilegeStatus.REVOKED: frozenset(),
}


class PrivilegeStateStore:
    def __init__(self) -> None:
        self._records: dict[str, PrivilegeStateRecord] = {}

    def create(
        self,
        request: PrivilegeRequest,
        *,
        now: datetime,
    ) -> PrivilegeStateRecord:
        if request.request_id in self._records:
            raise ValueError("privilege request already exists.")

        record = PrivilegeStateRecord(
            request=request,
            request_fingerprint=privilege_request_fingerprint(
                request
            ),
            status=PrivilegeStatus.PENDING,
            updated_at=now,
        )

        self._records[request.request_id] = record
        return record

    def get(
        self,
        request_id: str,
    ) -> PrivilegeStateRecord | None:
        return self._records.get(request_id)

    def transition(
        self,
        request_id: str,
        status: PrivilegeStatus,
        *,
        now: datetime,
    ) -> PrivilegeStateRecord:
        record = self._require(request_id)

        if status not in _ALLOWED_TRANSITIONS[record.status]:
            raise ValueError(
                "invalid privilege state transition."
            )

        updated = replace(
            record,
            status=status,
            updated_at=now,
        )

        self._records[request_id] = updated
        return updated

    def request_revocation(
        self,
        request_id: str,
        *,
        now: datetime,
    ) -> PrivilegeStateRecord:
        record = self._require(request_id)

        if record.status is PrivilegeStatus.EXECUTING:
            updated = replace(
                record,
                cancellation_requested=True,
                updated_at=now,
            )
            self._records[request_id] = updated
            return updated

        return self.transition(
            request_id,
            PrivilegeStatus.REVOKED,
            now=now,
        )

    def _require(
        self,
        request_id: str,
    ) -> PrivilegeStateRecord:
        record = self.get(request_id)

        if record is None:
            raise KeyError("unknown privilege request.")

        return record
