"""Trusted policy rules for the PHASE 3 security foundation."""

from dataclasses import dataclass

from interfaces.security import ActionCategory, PermissionLevel


AI_ORCHESTRATE = "ai.orchestrate"


@dataclass(frozen=True, slots=True)
class PolicyRule:
    """Trusted metadata for one recognized action."""

    action_name: str
    category: ActionCategory
    required_permission: PermissionLevel
    requires_approval: bool = False
    deny_always: bool = False


def default_policy_rules() -> dict[str, PolicyRule]:
    """Return minimal foundation rules.

    These actions define policy behavior only. They do not implement tools,
    OS execution, filesystem access, or autonomous behavior.
    """

    rules = (
        PolicyRule(
            action_name="foundation.status.read",
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        PolicyRule(
            action_name=AI_ORCHESTRATE,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        PolicyRule(
            action_name="tool.sensitive.execute",
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        PolicyRule(
            action_name="security.permission.change",
            category=ActionCategory.PERMISSION_MANAGEMENT,
            required_permission=PermissionLevel.ADMIN,
            deny_always=True,
        ),
    )

    return {rule.action_name: rule for rule in rules}
