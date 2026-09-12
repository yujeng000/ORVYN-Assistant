"""Translate Tool definitions into trusted Phase 3 policy rules."""

from agents.capabilities import CapabilityRegistry
from interfaces.security import ActionCategory
from policy.rules import PolicyRule
from tools.registry import ToolRegistry


def build_tool_policy_rules(
    tools: ToolRegistry,
    capabilities: CapabilityRegistry,
) -> dict[str, PolicyRule]:
    rules: dict[str, PolicyRule] = {}

    for tool in tools.definitions():
        capability = capabilities.get(tool.required_capability)

        if capability is None:
            continue

        rules[tool.name] = PolicyRule(
            action_name=tool.name,
            category=(
                # Imported lazily only to keep rule construction local.
                _category_for(tool.approval_required)
            ),
            required_permission=capability.required_permission,
            requires_approval=(
                tool.approval_required or capability.approval_required
            ),
        )

    return rules


def _category_for(
    approval_required: bool,
) -> ActionCategory:
    if approval_required:
        return ActionCategory.SENSITIVE

    return ActionCategory.READ_ONLY
