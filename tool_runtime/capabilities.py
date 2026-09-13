"""Explicit caller capability grants for Tool Runtime."""

from dataclasses import dataclass, replace


@dataclass(frozen=True, slots=True)
class CallerCapabilityRecord:
    principal_id: str
    granted_capabilities: frozenset[str]

    def __post_init__(self) -> None:
        if not self.principal_id.strip():
            raise ValueError("principal_id must not be empty.")


class CallerCapabilityStore:
    """Trusted capability assignment boundary.

    Tool requests cannot mutate this store.
    """

    def __init__(self) -> None:
        self._records: dict[str, CallerCapabilityRecord] = {}

    def register(
        self,
        principal_id: str,
        capabilities: frozenset[str] = frozenset(),
    ) -> None:
        if principal_id in self._records:
            raise ValueError("caller already registered.")

        self._records[principal_id] = CallerCapabilityRecord(
            principal_id=principal_id,
            granted_capabilities=capabilities,
        )

    def get(
        self,
        principal_id: str,
    ) -> CallerCapabilityRecord | None:
        return self._records.get(principal_id)

    def grant(
        self,
        principal_id: str,
        capability: str,
    ) -> None:
        record = self._require(principal_id)
        capabilities = set(record.granted_capabilities)
        capabilities.add(capability)

        self._records[principal_id] = replace(
            record,
            granted_capabilities=frozenset(capabilities),
        )

    def revoke(
        self,
        principal_id: str,
        capability: str,
    ) -> None:
        record = self._require(principal_id)
        capabilities = set(record.granted_capabilities)
        capabilities.discard(capability)

        self._records[principal_id] = replace(
            record,
            granted_capabilities=frozenset(capabilities),
        )

    def has(
        self,
        principal_id: str,
        capability: str,
    ) -> bool:
        record = self.get(principal_id)

        return (
            record is not None
            and capability in record.granted_capabilities
        )

    def _require(
        self,
        principal_id: str,
    ) -> CallerCapabilityRecord:
        record = self.get(principal_id)

        if record is None:
            raise KeyError("unknown caller.")

        return record
