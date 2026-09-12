"""Memory-specific policy rules using the PHASE 3 policy engine."""

from interfaces.security import ActionCategory, PermissionLevel
from policy.rules import PolicyRule

MEMORY_READ = "memory.read"
MEMORY_CONTEXT_BUILD = "memory.context.build"
MEMORY_CREATE_PERSISTENT = "memory.create.persistent"
MEMORY_CREATE_SENSITIVE = "memory.create.sensitive"
MEMORY_UPDATE = "memory.update"
MEMORY_DELETE = "memory.delete"
MEMORY_INVALIDATE = "memory.invalidate"


def default_memory_policy_rules() -> dict[str, PolicyRule]:
    return {
        MEMORY_READ: PolicyRule(
            action_name=MEMORY_READ,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        MEMORY_CONTEXT_BUILD: PolicyRule(
            action_name=MEMORY_CONTEXT_BUILD,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        MEMORY_CREATE_PERSISTENT: PolicyRule(
            action_name=MEMORY_CREATE_PERSISTENT,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        MEMORY_CREATE_SENSITIVE: PolicyRule(
            action_name=MEMORY_CREATE_SENSITIVE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.ADMIN,
            deny_always=True,
        ),
        MEMORY_UPDATE: PolicyRule(
            action_name=MEMORY_UPDATE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        MEMORY_DELETE: PolicyRule(
            action_name=MEMORY_DELETE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.ADMIN,
            requires_approval=True,
        ),
        MEMORY_INVALIDATE: PolicyRule(
            action_name=MEMORY_INVALIDATE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
    }
