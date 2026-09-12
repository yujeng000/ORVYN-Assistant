"""Rule-based fail-closed policy engine."""

from collections.abc import Mapping

from interfaces.security import (
    ActionCategory,
    PermissionLevel,
    PolicyDecision,
    PolicyEvaluation,
    SecurityRequest,
)
from policy.rules import PolicyRule


class RulePolicyEngine:
    """Evaluate actions only from a trusted policy rule registry."""

    def __init__(self, rules: Mapping[str, PolicyRule]) -> None:
        self._rules = dict(rules)

    def evaluate(self, request: SecurityRequest) -> PolicyEvaluation:
        rule = self._rules.get(request.action_name)

        if rule is None:
            return PolicyEvaluation(
                decision=PolicyDecision.DENY,
                category=ActionCategory.SENSITIVE,
                required_permission=PermissionLevel.ADMIN,
                reason="Unknown action; default deny.",
            )

        if rule.deny_always:
            return PolicyEvaluation(
                decision=PolicyDecision.DENY,
                category=rule.category,
                required_permission=rule.required_permission,
                reason="Action is explicitly denied by policy.",
            )

        if rule.requires_approval:
            return PolicyEvaluation(
                decision=PolicyDecision.REQUIRE_APPROVAL,
                category=rule.category,
                required_permission=rule.required_permission,
                reason="Explicit approval is required.",
            )

        return PolicyEvaluation(
            decision=PolicyDecision.ALLOW,
            category=rule.category,
            required_permission=rule.required_permission,
            reason="Action is recognized by policy.",
        )
