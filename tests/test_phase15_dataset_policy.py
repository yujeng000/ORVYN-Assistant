"""PHASE 15 dataset builder uses the existing central policy."""

from interfaces.security import (
    ActionCategory,
    PermissionLevel,
)
from policy.rules import (
    KNOWLEDGE_DATASET_BUILD,
    default_policy_rules,
)


def test_dataset_build_action_is_central_policy_rule():
    rule = default_policy_rules()[
        KNOWLEDGE_DATASET_BUILD
    ]

    assert rule.category is ActionCategory.READ_ONLY
    assert (
        rule.required_permission
        is PermissionLevel.BASIC
    )
    assert rule.requires_approval is False
