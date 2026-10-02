"""PHASE 15 evaluation remains inside central policy."""

from interfaces.security import (
    ActionCategory,
    PermissionLevel,
)
from policy.rules import (
    KNOWLEDGE_EVALUATE,
    default_policy_rules,
)


def test_knowledge_evaluate_is_read_only_central_policy_action():
    rule = default_policy_rules()[
        KNOWLEDGE_EVALUATE
    ]

    assert rule.category is ActionCategory.READ_ONLY
    assert rule.required_permission is PermissionLevel.BASIC
    assert rule.requires_approval is False
