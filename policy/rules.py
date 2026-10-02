"""Trusted policy rules for the PHASE 3 security foundation."""

from dataclasses import dataclass

from interfaces.security import ActionCategory, PermissionLevel

AI_ORCHESTRATE = "ai.orchestrate"
KNOWLEDGE_RETRIEVE = "knowledge.retrieve"
KNOWLEDGE_EVALUATE = "knowledge.evaluate"
KNOWLEDGE_APPROVE = "knowledge.approve"
KNOWLEDGE_REVOKE = "knowledge.revoke"
KNOWLEDGE_INVALIDATE = "knowledge.invalidate"
KNOWLEDGE_DELETE = "knowledge.delete"
KNOWLEDGE_DATASET_BUILD = "knowledge.dataset.build"
MODEL_TRAINING_PREPARE = "model.training.prepare"
MODEL_APPROVE = "model.approve"
MODEL_PROMOTE = "model.promote"
MODEL_ROLLBACK = "model.rollback"
MODEL_REVOKE = "model.revoke"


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
            action_name=KNOWLEDGE_RETRIEVE,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        PolicyRule(
            action_name=KNOWLEDGE_EVALUATE,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        PolicyRule(
            action_name=KNOWLEDGE_APPROVE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        PolicyRule(
            action_name=KNOWLEDGE_REVOKE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        PolicyRule(
            action_name=KNOWLEDGE_INVALIDATE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        PolicyRule(
            action_name=KNOWLEDGE_DELETE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        PolicyRule(
            action_name=KNOWLEDGE_DATASET_BUILD,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        PolicyRule(
            action_name=MODEL_TRAINING_PREPARE,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        PolicyRule(
            action_name=MODEL_APPROVE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        PolicyRule(
            action_name=MODEL_PROMOTE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        PolicyRule(
            action_name=MODEL_ROLLBACK,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        PolicyRule(
            action_name=MODEL_REVOKE,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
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
