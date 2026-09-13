"""Explicit user-approved Agent pairing abstraction."""

from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime

from agents.identity import (
    AgentRecord,
    AgentRegistry,
    AgentStatus,
)
from home_server.audit import (
    HomeServerAuditEvent,
    HomeServerAuditEventType,
    HomeServerAuditSink,
)
from home_server.directory import HomeServerAgentDirectory


def _utc_now() -> datetime:
    return datetime.now(UTC)


class AgentPairingManager:
    def __init__(
        self,
        *,
        agents: AgentRegistry,
        directory: HomeServerAgentDirectory,
        audit: HomeServerAuditSink,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._agents = agents
        self._directory = directory
        self._audit = audit
        self._clock = clock

    def request_pairing(
        self,
        *,
        agent_id: str,
        credential_id: str,
        device_name: str,
        protocol_version: str,
    ) -> None:
        self._agents.register(
            AgentRecord(
                agent_id=agent_id,
                credential_id=credential_id,
                status=AgentStatus.PENDING,
                granted_capabilities=frozenset(),
            )
        )

        self._directory.register_metadata(
            agent_id=agent_id,
            device_name=device_name,
            protocol_version=protocol_version,
        )

        self._record(
            HomeServerAuditEventType.AGENT_PAIRING_REQUESTED,
            agent_id,
            "Agent is waiting for explicit approval.",
        )

    def approve(
        self,
        agent_id: str,
        *,
        capabilities: frozenset[str],
    ) -> None:
        self._agents.authorize(agent_id)

        for capability in capabilities:
            self._agents.grant_capability(
                agent_id,
                capability,
            )

        self._record(
            HomeServerAuditEventType.AGENT_AUTHORIZED,
            agent_id,
            "Agent explicitly authorized.",
        )

    def revoke(self, agent_id: str) -> None:
        self._agents.revoke(agent_id)

        self._record(
            HomeServerAuditEventType.AGENT_REVOKED,
            agent_id,
            "Agent authorization revoked.",
        )

    def _record(
        self,
        event_type: HomeServerAuditEventType,
        agent_id: str,
        reason: str,
    ) -> None:
        with suppress(Exception):
            self._audit.record(
                HomeServerAuditEvent(
                    timestamp=self._clock(),
                    event_type=event_type,
                    agent_id=agent_id,
                    reason=reason,
                )
            )
