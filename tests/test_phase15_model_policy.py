"""PHASE 15 model lifecycle reuses the central security policy."""

from interfaces.security import (
    ActionCategory,
    PermissionLevel,
)
from policy.rules import (
    MODEL_APPROVE,
    MODEL_PROMOTE,
    MODEL_REVOKE,
    MODEL_ROLLBACK,
    MODEL_TRAINING_PREPARE,
    default_policy_rules,
)


def test_training_prepare_is_basic_read_only_policy_action():
    rule = default_policy_rules()[
        MODEL_TRAINING_PREPARE
    ]

    assert rule.category is ActionCategory.READ_ONLY
    assert rule.required_permission is PermissionLevel.BASIC
    assert rule.requires_approval is False


def test_model_mutations_require_sensitive_explicit_approval():
    rules = default_policy_rules()

    for action in (
        MODEL_APPROVE,
        MODEL_PROMOTE,
        MODEL_ROLLBACK,
        MODEL_REVOKE,
    ):
        rule = rules[action]

        assert rule.category is ActionCategory.SENSITIVE
        assert (
            rule.required_permission
            is PermissionLevel.SENSITIVE
        )
        assert rule.requires_approval is True
