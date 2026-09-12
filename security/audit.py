"""Security audit sinks."""

from interfaces.security import AuditEvent


class InMemoryAuditSink:
    """Collect audit events for foundation testing."""

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> None:
        self._events.append(event)

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._events)
