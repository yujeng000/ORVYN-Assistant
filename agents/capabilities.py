"""Capability definitions independent from per-agent grants."""

from dataclasses import dataclass
from enum import StrEnum

from interfaces.security import PermissionLevel


class CapabilityRisk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class CapabilityDefinition:
    name: str
    risk_level: CapabilityRisk
    required_permission: PermissionLevel
    approval_required: bool

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("capability name must not be empty.")


class CapabilityRegistry:
    """Registry of capability definitions, not capability grants."""

    def __init__(self) -> None:
        self._definitions: dict[str, CapabilityDefinition] = {}

    def register(self, definition: CapabilityDefinition) -> None:
        if definition.name in self._definitions:
            raise ValueError("capability already registered.")
        self._definitions[definition.name] = definition

    def get(self, name: str) -> CapabilityDefinition | None:
        return self._definitions.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._definitions))
