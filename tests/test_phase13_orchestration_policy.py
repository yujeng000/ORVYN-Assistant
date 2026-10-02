"""PHASE 13 policy integration tests."""

from interfaces.security import (
    ActionCategory,
    IdentityType,
    PermissionLevel,
    PolicyDecision,
    RequestIdentity,
    SecurityRequest,
)
from policy.engine import RulePolicyEngine
from policy.rules import AI_ORCHESTRATE, default_policy_rules


def test_ai_orchestration_is_explicitly_registered() -> None:
    rules = default_policy_rules()

    rule = rules[AI_ORCHESTRATE]

    assert rule.action_name == AI_ORCHESTRATE
    assert rule.category is ActionCategory.READ_ONLY
    assert rule.required_permission is PermissionLevel.BASIC
    assert rule.requires_approval is False
    assert rule.deny_always is False


def test_ai_orchestration_policy_is_not_unknown_action() -> None:
    engine = RulePolicyEngine(
        default_policy_rules()
    )

    request = SecurityRequest(
        request_id="request-phase13",
        identity=RequestIdentity(
            principal_id="controller-test",
            identity_type=IdentityType.USER,
            permission_level=PermissionLevel.BASIC,
        ),
        action_name=AI_ORCHESTRATE,
    )

    evaluation = engine.evaluate(request)

    assert evaluation.decision is PolicyDecision.ALLOW
    assert (
        evaluation.required_permission
        is PermissionLevel.BASIC
    )


def test_unknown_ai_action_remains_default_denied() -> None:
    engine = RulePolicyEngine(
        default_policy_rules()
    )

    request = SecurityRequest(
        request_id="request-phase13-unknown",
        identity=RequestIdentity(
            principal_id="controller-test",
            identity_type=IdentityType.USER,
            permission_level=PermissionLevel.ADMIN,
        ),
        action_name="ai.unrestricted.execute",
    )

    evaluation = engine.evaluate(request)

    assert evaluation.decision is PolicyDecision.DENY
