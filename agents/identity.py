"""Agent identity registry and revocation state."""

from dataclasses import dataclass, replace
from enum import StrEnum


class AgentStatus(StrEnum):
    REGISTERED = "registered"
    PENDING = "pending"
    AUTHORIZED = "authorized"
    REVOKED = "revoked"
    OFFLINE = "offline"


@dataclass(frozen=True, slots=True)
class AgentRecord:
    agent_id: str
    credential_id: str
    status: AgentStatus
    granted_capabilities: frozenset[str]

    def __post_init__(self) -> None:
        if not self.agent_id.strip():
            raise ValueError("agent_id must not be empty.")
        if not self.credential_id.strip():
            raise ValueError("credential_id must not be empty.")


class AgentRegistry:
    """Explicit registry for known agent identities."""

    def __init__(self) -> None:
        self._records: dict[str, AgentRecord] = {}

    def register(self, record: AgentRecord) -> None:
        if record.agent_id in self._records:
            raise ValueError("agent_id already registered.")
        self._records[record.agent_id] = record

    def get(self, agent_id: str) -> AgentRecord | None:
        return self._records.get(agent_id)

    def authorize(self, agent_id: str) -> None:
        record = self._require(agent_id)

        if record.status is AgentStatus.REVOKED:
            raise ValueError("revoked agent cannot be re-authorized.")

        self._records[agent_id] = replace(
            record,
            status=AgentStatus.AUTHORIZED,
        )

    def revoke(self, agent_id: str) -> None:
        record = self._require(agent_id)
        self._records[agent_id] = replace(
            record,
            status=AgentStatus.REVOKED,
            granted_capabilities=frozenset(),
        )

    def mark_offline(self, agent_id: str) -> None:
        record = self._require(agent_id)

        if record.status is AgentStatus.REVOKED:
            return

        self._records[agent_id] = replace(
            record,
            status=AgentStatus.OFFLINE,
        )

    def grant_capability(self, agent_id: str, capability: str) -> None:
        record = self._require(agent_id)

        if record.status is AgentStatus.REVOKED:
            raise ValueError(
                "cannot grant capability to revoked agent."
            )

        if not capability.strip():
            raise ValueError("capability must not be empty.")

        capabilities = set(record.granted_capabilities)
        capabilities.add(capability)

        self._records[agent_id] = replace(
            record,
            granted_capabilities=frozenset(capabilities),
        )

    def revoke_capability(self, agent_id: str, capability: str) -> None:
        record = self._require(agent_id)

        capabilities = set(record.granted_capabilities)
        capabilities.discard(capability)

        self._records[agent_id] = replace(
            record,
            granted_capabilities=frozenset(capabilities),
        )

    def _require(self, agent_id: str) -> AgentRecord:
        record = self._records.get(agent_id)
        if record is None:
            raise KeyError("unknown agent.")
        return record
