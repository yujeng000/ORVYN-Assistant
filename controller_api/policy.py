"""PHASE 3 policy rules for controller API actions."""

from interfaces.security import ActionCategory, PermissionLevel
from policy.rules import PolicyRule

API_STATUS_READ = "api.status.read"
API_INTERNAL_FAILURE = "api.internal.failure"
API_SENSITIVE_TEST = "api.sensitive.test"
API_ALWAYS_DENIED = "api.always.denied"


def default_api_policy_rules() -> dict[str, PolicyRule]:
    return {
        API_STATUS_READ: PolicyRule(
            action_name=API_STATUS_READ,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        API_INTERNAL_FAILURE: PolicyRule(
            action_name=API_INTERNAL_FAILURE,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        API_SENSITIVE_TEST: PolicyRule(
            action_name=API_SENSITIVE_TEST,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=True,
        ),
        API_ALWAYS_DENIED: PolicyRule(
            action_name=API_ALWAYS_DENIED,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.ADMIN,
            deny_always=True,
        ),
    }
