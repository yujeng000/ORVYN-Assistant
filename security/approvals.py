"""Trusted approval storage abstraction for PHASE 3 tests/foundation."""

from interfaces.security import ApprovalRecord


class InMemoryApprovalStore:
    """Minimal trusted approval store.

    The AI provider is never given this store. A future authenticated user/APK
    approval boundary may replace this implementation.
    """

    def __init__(self) -> None:
        self._records: dict[str, ApprovalRecord] = {}

    def add(self, record: ApprovalRecord) -> None:
        if not record.approval_id.strip():
            raise ValueError("approval_id must not be empty.")

        if record.approval_id in self._records:
            raise ValueError("approval_id already exists.")

        self._records[record.approval_id] = record

    def get(self, approval_id: str) -> ApprovalRecord | None:
        return self._records.get(approval_id)
