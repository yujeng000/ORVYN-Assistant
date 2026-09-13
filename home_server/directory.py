"""Home Server view of registered Agent connection metadata."""

from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum

from agents.identity import (
    AgentRegistry,
    AgentStatus,
)


class AgentConnectionState(StrEnum):
    DISCONNECTED = "disconnected"
    CONNECTED = "connected"


@dataclass(frozen=True, slots=True)
class AgentConnectionRecord:
    agent_id: str
    device_name: str
    protocol_version: str
    state: AgentConnectionState
    last_seen: datetime | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("agent_id", self.agent_id),
            ("device_name", self.device_name),
            ("protocol_version", self.protocol_version),
        ):
            if not value.strip():
                raise ValueError(
                    f"{name} must not be empty."
                )

        if (
            self.last_seen is not None
            and self.last_seen.tzinfo is None
        ):
            raise ValueError(
                "last_seen must be timezone-aware."
            )


@dataclass(frozen=True, slots=True)
class HomeAgentView:
    agent_id: str
    device_name: str
    protocol_version: str
    authorization_state: AgentStatus
    connection_state: AgentConnectionState
    capabilities: frozenset[str]
    last_seen: datetime | None


class HomeServerAgentDirectory:
    def __init__(self, registry: AgentRegistry) -> None:
        self._registry = registry
        self._connections: dict[
            str,
            AgentConnectionRecord,
        ] = {}

    def register_metadata(
        self,
        *,
        agent_id: str,
        device_name: str,
        protocol_version: str,
    ) -> None:
        if self._registry.get(agent_id) is None:
            raise KeyError("unknown agent.")

        if agent_id in self._connections:
            raise ValueError(
                "agent metadata already registered."
            )

        self._connections[agent_id] = AgentConnectionRecord(
            agent_id=agent_id,
            device_name=device_name,
            protocol_version=protocol_version,
            state=AgentConnectionState.DISCONNECTED,
        )

    def mark_connected(
        self,
        agent_id: str,
        *,
        seen_at: datetime,
    ) -> None:
        record = self._require(agent_id)

        if seen_at.tzinfo is None:
            raise ValueError(
                "seen_at must be timezone-aware."
            )

        self._connections[agent_id] = replace(
            record,
            state=AgentConnectionState.CONNECTED,
            last_seen=seen_at,
        )

    def mark_disconnected(
        self,
        agent_id: str,
        *,
        seen_at: datetime,
    ) -> None:
        record = self._require(agent_id)

        if seen_at.tzinfo is None:
            raise ValueError(
                "seen_at must be timezone-aware."
            )

        self._connections[agent_id] = replace(
            record,
            state=AgentConnectionState.DISCONNECTED,
            last_seen=seen_at,
        )

    def view(self, agent_id: str) -> HomeAgentView | None:
        identity = self._registry.get(agent_id)
        connection = self._connections.get(agent_id)

        if identity is None or connection is None:
            return None

        return HomeAgentView(
            agent_id=identity.agent_id,
            device_name=connection.device_name,
            protocol_version=connection.protocol_version,
            authorization_state=identity.status,
            connection_state=connection.state,
            capabilities=identity.granted_capabilities,
            last_seen=connection.last_seen,
        )

    def _require(
        self,
        agent_id: str,
    ) -> AgentConnectionRecord:
        record = self._connections.get(agent_id)

        if record is None:
            raise KeyError(
                "unknown agent connection metadata."
            )

        return record
