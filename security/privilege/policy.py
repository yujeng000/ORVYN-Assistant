"""Privilege-layer action metadata and actor registry."""

from dataclasses import dataclass

from agents.capabilities import CapabilityRisk
from interfaces.security import PermissionLevel
from security.privilege.contracts import (
    PrivilegeLevel,
    PrivilegeRequest,
)


@dataclass(frozen=True, slots=True)
class PrivilegeActionDefinition:
    tool_id: str
    capability: str
    risk_level: CapabilityRisk
    privilege_level: PrivilegeLevel
    required_permission: PermissionLevel
    approval_required: bool
    allowed_targets: frozenset[str]

    def __post_init__(self) -> None:
        if not self.tool_id.strip():
            raise ValueError("tool_id must not be empty.")

        if not self.capability.strip():
            raise ValueError("capability must not be empty.")

        if "*" in self.capability:
            raise ValueError(
                "wildcard privileged capability is forbidden."
            )

        if self.capability == "root.anything":
            raise ValueError(
                "root.anything capability is forbidden."
            )

        if not self.allowed_targets:
            raise ValueError(
                "allowed_targets must not be empty."
            )


class PrivilegeActionRegistry:
    def __init__(self) -> None:
        self._definitions: dict[
            str,
            PrivilegeActionDefinition,
        ] = {}

    def register(
        self,
        definition: PrivilegeActionDefinition,
    ) -> None:
        if definition.tool_id in self._definitions:
            raise ValueError(
                "privileged action already registered."
            )

        self._definitions[definition.tool_id] = definition

    def get(
        self,
        tool_id: str,
    ) -> PrivilegeActionDefinition | None:
        return self._definitions.get(tool_id)

    def validate(
        self,
        request: PrivilegeRequest,
    ) -> str | None:
        definition = self.get(request.tool_id)

        if definition is None:
            return "Privileged action is not registered."

        if (
            request.requested_capability
            != definition.capability
        ):
            return "Privileged capability mismatch."

        if request.risk_level is not definition.risk_level:
            return "Privileged risk metadata mismatch."

        if (
            request.privilege_level
            is not definition.privilege_level
        ):
            return "Privilege level mismatch."

        if (
            request.approval_required
            is not definition.approval_required
        ):
            return "Approval requirement mismatch."

        if request.target not in definition.allowed_targets:
            return "Privilege target is not allowlisted."

        return None


class PrivilegeActorRegistry:
    def __init__(self) -> None:
        self._actors: set[str] = set()

    def register(self, principal_id: str) -> None:
        if not principal_id.strip():
            raise ValueError(
                "principal_id must not be empty."
            )

        if principal_id in self._actors:
            raise ValueError(
                "privilege actor already registered."
            )

        self._actors.add(principal_id)

    def contains(self, principal_id: str) -> bool:
        return principal_id in self._actors
