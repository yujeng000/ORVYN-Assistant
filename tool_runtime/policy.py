"""Build PHASE 3 policy rules from controlled tool metadata."""

from agents.capabilities import CapabilityRegistry
from interfaces.security import ActionCategory
from policy.rules import PolicyRule
from tool_runtime.registry import ToolRegistry


def build_runtime_tool_policy_rules(
    tools: ToolRegistry,
    capabilities: CapabilityRegistry,
) -> dict[str, PolicyRule]:
    rules: dict[str, PolicyRule] = {}

    for tool in tools.list_tools():
        capability = capabilities.get(tool.capability)

        if capability is None:
            continue

        rules[tool.tool_id] = PolicyRule(
            action_name=tool.tool_id,
            category=(
                ActionCategory.SENSITIVE
                if capability.approval_required
                else ActionCategory.READ_ONLY
            ),
            required_permission=tool.required_permission,
            requires_approval=tool.approval_required,
        )

    return rules
