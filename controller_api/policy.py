"""PHASE 3 policy rules for controller API actions."""

from interfaces.security import ActionCategory, PermissionLevel
from policy.rules import PolicyRule

API_STATUS_READ = "api.status.read"
API_INTERNAL_FAILURE = "api.internal.failure"
API_SENSITIVE_TEST = "api.sensitive.test"
API_ALWAYS_DENIED = "api.always.denied"

API_PRIVILEGE_APPROVE = "api.privilege.approve"
API_PRIVILEGE_DENY = "api.privilege.deny"
API_PRIVILEGE_REVOKE = "api.privilege.revoke"
API_PRIVILEGE_PENDING_READ = "api.privilege.pending.read"

# Dedicated ALCYONE APK backend actions (Subfase 2A).  Device scope
# checks happen in the APK API layer; these rules are the policy
# backstop evaluated by SecurityAuthorizer for every request.
API_APK_STATUS_READ = "api.apk.status.read"
API_APK_CHAT = "api.apk.chat"
API_APK_APPROVAL_READ = "api.apk.approval.read"
API_APK_APPROVAL_DECIDE = "api.apk.approval.decide"
API_APK_LOGOUT = "api.apk.logout"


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
        API_PRIVILEGE_APPROVE: PolicyRule(
            action_name=API_PRIVILEGE_APPROVE,
            category=ActionCategory.PERMISSION_MANAGEMENT,
            required_permission=PermissionLevel.ADMIN,
        ),
        API_PRIVILEGE_DENY: PolicyRule(
            action_name=API_PRIVILEGE_DENY,
            category=ActionCategory.PERMISSION_MANAGEMENT,
            required_permission=PermissionLevel.ADMIN,
        ),
        API_PRIVILEGE_REVOKE: PolicyRule(
            action_name=API_PRIVILEGE_REVOKE,
            category=ActionCategory.PERMISSION_MANAGEMENT,
            required_permission=PermissionLevel.ADMIN,
        ),
        API_PRIVILEGE_PENDING_READ: PolicyRule(
            action_name=API_PRIVILEGE_PENDING_READ,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.ADMIN,
        ),
        API_APK_STATUS_READ: PolicyRule(
            action_name=API_APK_STATUS_READ,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
        ),
        API_APK_CHAT: PolicyRule(
            action_name=API_APK_CHAT,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.BASIC,
        ),
        API_APK_APPROVAL_READ: PolicyRule(
            action_name=API_APK_APPROVAL_READ,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.ADMIN,
        ),
        API_APK_APPROVAL_DECIDE: PolicyRule(
            action_name=API_APK_APPROVAL_DECIDE,
            category=ActionCategory.PERMISSION_MANAGEMENT,
            required_permission=PermissionLevel.ADMIN,
        ),
        API_APK_LOGOUT: PolicyRule(
            action_name=API_APK_LOGOUT,
            category=ActionCategory.PERMISSION_MANAGEMENT,
            required_permission=PermissionLevel.BASIC,
        ),
    }
