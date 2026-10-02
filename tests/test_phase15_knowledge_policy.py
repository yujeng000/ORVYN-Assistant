"""PHASE 15 integration with the existing central policy rules."""

from interfaces.security import (
    ActionCategory,
    PermissionLevel,
)
from policy.rules import (
    KNOWLEDGE_APPROVE,
    KNOWLEDGE_DELETE,
    KNOWLEDGE_INVALIDATE,
    KNOWLEDGE_RETRIEVE,
    KNOWLEDGE_REVOKE,
    default_policy_rules,
)


def test_knowledge_actions_are_in_existing_policy_registry():
    rules = default_policy_rules()

    assert KNOWLEDGE_RETRIEVE in rules
    assert KNOWLEDGE_APPROVE in rules
    assert KNOWLEDGE_REVOKE in rules
    assert KNOWLEDGE_INVALIDATE in rules
    assert KNOWLEDGE_DELETE in rules


def test_retrieval_is_read_only_basic_permission():
    rule = default_policy_rules()[
        KNOWLEDGE_RETRIEVE
    ]

    assert rule.category is ActionCategory.READ_ONLY
    assert rule.required_permission is PermissionLevel.BASIC
    assert rule.requires_approval is False


def test_mutating_knowledge_actions_require_sensitive_approval():
    rules = default_policy_rules()

    for action_name in (
        KNOWLEDGE_APPROVE,
        KNOWLEDGE_REVOKE,
        KNOWLEDGE_INVALIDATE,
        KNOWLEDGE_DELETE,
    ):
        rule = rules[action_name]

        assert rule.category is ActionCategory.SENSITIVE
        assert (
            rule.required_permission
            is PermissionLevel.SENSITIVE
        )
        assert rule.requires_approval is True
