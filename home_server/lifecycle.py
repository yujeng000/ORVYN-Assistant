"""Home Server Agent discovery and connection lifecycle."""

from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime

from agents.identity import AgentRegistry
from home_server.audit import (
    HomeServerAuditEvent,
    HomeServerAuditEventType,
    HomeServerAuditSink,
)
from home_server.directory import HomeServerAgentDirectory


def _utc_now() -> datetime:
    return datetime.now(UTC)


class AgentLifecycleManager:
    """Discovery is informational and never grants authorization."""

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

    def discovered(self, agent_id: str) -> None:
        if not agent_id.strip():
            raise ValueError("agent_id must not be empty.")

        self._record(
            HomeServerAuditEventType.AGENT_DISCOVERED,
            agent_id,
            "Agent discovered; trust has not been granted.",
        )

    def connected(self, agent_id: str) -> None:
        if self._agents.get(agent_id) is None:
            raise KeyError("unknown agent.")

        now = self._clock()

        self._directory.mark_connected(
            agent_id,
            seen_at=now,
        )

        self._record(
            HomeServerAuditEventType.AGENT_CONNECTED,
            agent_id,
            "Agent connection established.",
        )

    def disconnected(self, agent_id: str) -> None:
        if self._agents.get(agent_id) is None:
            raise KeyError("unknown agent.")

        now = self._clock()

        self._directory.mark_disconnected(
            agent_id,
            seen_at=now,
        )

        self._record(
            HomeServerAuditEventType.AGENT_DISCONNECTED,
            agent_id,
            "Agent connection closed.",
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
