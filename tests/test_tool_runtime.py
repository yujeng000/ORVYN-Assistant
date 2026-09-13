"""PHASE 7 controlled Tool Runtime tests."""

import ast
import inspect
from datetime import UTC, datetime

import pytest

from agents.capabilities import (
    CapabilityDefinition,
    CapabilityRegistry,
    CapabilityRisk,
)
from controller_api.contracts import (
    ApiParameter,
    ApiPayload,
    ApiRequest,
)
from interfaces.security import (
    ActionCategory,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from policy.engine import RulePolicyEngine
from policy.rules import PolicyRule
from providers.deepseek import provider as deepseek_provider_module
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker
from tool_runtime.adapters import (
    ApiToolRequestBuilder,
    ProviderToolRequestBuilder,
)
from tool_runtime.audit import InMemoryToolAuditSink
from tool_runtime.capabilities import CallerCapabilityStore
from tool_runtime.contracts import (
    ToolAvailability,
    ToolContract,
    ToolErrorCode,
    ToolExecutionMode,
    ToolFieldKind,
    ToolFieldSpec,
    ToolRequest,
    ToolResultStatus,
    ToolValue,
)
from tool_runtime.execution import (
    ExecutionBoundaryError,
    InProcessTestExecutionBoundary,
)
from tool_runtime.gateway import ToolGateway
from tool_runtime.manager import ToolManager
from tool_runtime.policy import build_runtime_tool_policy_rules
from tool_runtime.registry import ToolRegistry
from tool_runtime.test_tools import (
    EchoTool,
    FailingTool,
    InvalidOutputTool,
    MathAddTool,
    StatusTool,
)

NOW = datetime(2026, 9, 13, 13, 0, tzinfo=UTC)

ECHO_CAPABILITY = "tool.test.echo"
STATUS_CAPABILITY = "tool.test.status"
MATH_CAPABILITY = "tool.test.math"


def _identity(
    *,
    principal_id: str = "ai-test",
    identity_type: IdentityType = IdentityType.AI_PROVIDER,
    permission: PermissionLevel = PermissionLevel.BASIC,
) -> RequestIdentity:
    return RequestIdentity(
        principal_id=principal_id,
        identity_type=identity_type,
        permission_level=permission,
    )


def _echo_contract(
    *,
    availability: ToolAvailability = ToolAvailability.ENABLED,
    capability: str = ECHO_CAPABILITY,
) -> ToolContract:
    return ToolContract(
        tool_id="tool.test.echo",
        name="Test Echo",
        version="1.0",
        description="Returns a validated test string.",
        capability=capability,
        input_schema=(
            ToolFieldSpec(
                name="message",
                kind=ToolFieldKind.STRING,
            ),
        ),
        output_schema=(
            ToolFieldSpec(
                name="message",
                kind=ToolFieldKind.STRING,
            ),
        ),
        risk_level=CapabilityRisk.LOW,
        execution_mode=ToolExecutionMode.IN_PROCESS_TEST,
        required_permission=PermissionLevel.BASIC,
        approval_required=False,
        timeout_ms=1000,
        availability=availability,
    )


def _status_contract() -> ToolContract:
    return ToolContract(
        tool_id="tool.test.status",
        name="Test Status",
        version="1.0",
        description="Returns static test status.",
        capability=STATUS_CAPABILITY,
        input_schema=(),
        output_schema=(
            ToolFieldSpec(
                name="status",
                kind=ToolFieldKind.STRING,
            ),
        ),
        risk_level=CapabilityRisk.LOW,
        execution_mode=ToolExecutionMode.IN_PROCESS_TEST,
        required_permission=PermissionLevel.BASIC,
        approval_required=False,
        timeout_ms=1000,
    )


def _math_contract() -> ToolContract:
    return ToolContract(
        tool_id="tool.test.math",
        name="Test Math",
        version="1.0",
        description="Adds two validated integers.",
        capability=MATH_CAPABILITY,
        input_schema=(
            ToolFieldSpec(
                name="left",
                kind=ToolFieldKind.INTEGER,
            ),
            ToolFieldSpec(
                name="right",
                kind=ToolFieldKind.INTEGER,
            ),
        ),
        output_schema=(
            ToolFieldSpec(
                name="result",
                kind=ToolFieldKind.INTEGER,
            ),
        ),
        risk_level=CapabilityRisk.LOW,
        execution_mode=ToolExecutionMode.IN_PROCESS_TEST,
        required_permission=PermissionLevel.BASIC,
        approval_required=False,
        timeout_ms=1000,
    )


def _capabilities() -> CapabilityRegistry:
    capabilities = CapabilityRegistry()

    for name in (
        ECHO_CAPABILITY,
        STATUS_CAPABILITY,
        MATH_CAPABILITY,
    ):
        capabilities.register(
            CapabilityDefinition(
                name=name,
                risk_level=CapabilityRisk.LOW,
                required_permission=PermissionLevel.BASIC,
                approval_required=False,
            )
        )

    return capabilities


def _build(
    *,
    caller_permissions: PermissionLevel = PermissionLevel.BASIC,
    caller_grants: frozenset[str] = frozenset(
        {
            ECHO_CAPABILITY,
            STATUS_CAPABILITY,
            MATH_CAPABILITY,
        }
    ),
    echo_availability: ToolAvailability = ToolAvailability.ENABLED,
    max_payload_chars: int = 1024,
):
    registry = ToolRegistry()
    registry.register(
        _echo_contract(
            availability=echo_availability,
        )
    )
    registry.register(_status_contract())
    registry.register(_math_contract())

    capabilities = _capabilities()

    caller_store = CallerCapabilityStore()
    caller_store.register(
        "ai-test",
        caller_grants,
    )

    approvals = InMemoryApprovalStore()

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            build_runtime_tool_policy_rules(
                registry,
                capabilities,
            )
        ),
        StrictPermissionChecker(
            approvals,
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    boundary = InProcessTestExecutionBoundary()
    boundary.register_handler(
        "tool.test.echo",
        EchoTool(),
    )
    boundary.register_handler(
        "tool.test.status",
        StatusTool(),
    )
    boundary.register_handler(
        "tool.test.math",
        MathAddTool(),
    )

    audit = InMemoryToolAuditSink()

    manager = ToolManager(
        registry=registry,
        capability_definitions=capabilities,
        caller_capabilities=caller_store,
        authorizer=authorizer,
        execution_boundary=boundary,
        audit=audit,
        max_payload_chars=max_payload_chars,
        clock=lambda: NOW,
    )

    gateway = ToolGateway(manager)

    return (
        registry,
        capabilities,
        caller_store,
        boundary,
        audit,
        gateway,
        caller_permissions,
    )


def _request(
    *,
    caller: RequestIdentity | None = None,
    tool_id: str = "tool.test.echo",
    inputs: tuple[ToolValue, ...] = (
        ToolValue(
            name="message",
            value="hello",
        ),
    ),
    protocol_version: str = "1.0",
) -> ToolRequest:
    return ToolRequest(
        protocol_version=protocol_version,
        request_id="tool-request-1",
        caller=caller or _identity(),
        tool_id=tool_id,
        timestamp=NOW,
        inputs=inputs,
    )


def test_valid_tool_registration() -> None:
    registry = ToolRegistry()
    tool = _echo_contract()

    registry.register(tool)

    assert registry.get(tool.tool_id) == tool


def test_duplicate_registration_rejected() -> None:
    registry = ToolRegistry()
    tool = _echo_contract()

    registry.register(tool)

    with pytest.raises(ValueError):
        registry.register(tool)


def test_unknown_tool_rejected() -> None:
    *_, gateway, _ = _build()

    result = gateway.submit(
        _request(tool_id="tool.unknown")
    )

    assert result.status is ToolResultStatus.NOT_FOUND
    assert result.error_code is ToolErrorCode.UNKNOWN_TOOL


def test_valid_tool_request() -> None:
    *_, gateway, _ = _build()

    result = gateway.submit(_request())

    assert result.status is ToolResultStatus.SUCCESS


def test_malformed_request_rejected() -> None:
    *_, gateway, _ = _build()

    result = gateway.submit(
        {"invalid": "request"}
    )

    assert result.status is ToolResultStatus.INVALID_REQUEST


def test_oversized_payload_rejected() -> None:
    *_, gateway, _ = _build(
        max_payload_chars=20
    )

    result = gateway.submit(
        _request(
            inputs=(
                ToolValue(
                    name="message",
                    value="x" * 100,
                ),
            )
        )
    )

    assert result.status is ToolResultStatus.INVALID_REQUEST


def test_invalid_caller_rejected() -> None:
    *_, gateway, _ = _build()

    result = gateway.submit(
        _request(
            caller=_identity(
                principal_id="unknown-ai"
            )
        )
    )

    assert result.error_code is ToolErrorCode.UNKNOWN_CALLER


def test_missing_capability_rejected() -> None:
    *_, gateway, _ = _build(
        caller_grants=frozenset()
    )

    result = gateway.submit(_request())

    assert result.error_code is ToolErrorCode.CAPABILITY_DENIED


def test_permission_denied() -> None:
    *_, gateway, _ = _build()

    result = gateway.submit(
        _request(
            caller=_identity(
                permission=PermissionLevel.NONE
            )
        )
    )

    assert result.status is ToolResultStatus.DENIED


def test_policy_denied() -> None:
    registry, capabilities, caller_store, boundary, audit, _, _ = _build()

    deny_rules = {
        "tool.test.echo": PolicyRule(
            action_name="tool.test.echo",
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.ADMIN,
            deny_always=True,
        )
    }

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(deny_rules),
        StrictPermissionChecker(
            InMemoryApprovalStore(),
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    manager = ToolManager(
        registry=registry,
        capability_definitions=capabilities,
        caller_capabilities=caller_store,
        authorizer=authorizer,
        execution_boundary=boundary,
        audit=audit,
        max_payload_chars=1024,
        clock=lambda: NOW,
    )

    result = manager.execute(
        _request(
            caller=_identity(
                permission=PermissionLevel.ADMIN
            )
        )
    )

    assert result.status is ToolResultStatus.DENIED


def test_successful_echo_execution() -> None:
    *_, gateway, _ = _build()

    result = gateway.submit(_request())

    assert result.output == (
        ToolValue(
            name="message",
            value="hello",
        ),
    )


def test_status_tool_execution() -> None:
    *_, gateway, _ = _build()

    result = gateway.submit(
        _request(
            tool_id="tool.test.status",
            inputs=(),
        )
    )

    assert result.status is ToolResultStatus.SUCCESS


def test_math_tool_execution() -> None:
    *_, gateway, _ = _build()

    result = gateway.submit(
        _request(
            tool_id="tool.test.math",
            inputs=(
                ToolValue(name="left", value=2),
                ToolValue(name="right", value=3),
            ),
        )
    )

    assert result.output == (
        ToolValue(name="result", value=5),
    )


def test_tool_execution_failure_is_safe() -> None:
    registry, capabilities, caller_store, boundary, audit, _, _ = _build()

    boundary = InProcessTestExecutionBoundary()
    boundary.register_handler(
        "tool.test.echo",
        FailingTool(),
    )

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            build_runtime_tool_policy_rules(
                registry,
                capabilities,
            )
        ),
        StrictPermissionChecker(
            InMemoryApprovalStore(),
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    manager = ToolManager(
        registry=registry,
        capability_definitions=capabilities,
        caller_capabilities=caller_store,
        authorizer=authorizer,
        execution_boundary=boundary,
        audit=audit,
        max_payload_chars=1024,
        clock=lambda: NOW,
    )

    result = manager.execute(_request())

    assert result.status is ToolResultStatus.ERROR
    assert result.error_message is not None
    assert "RuntimeError" not in result.error_message


def test_invalid_tool_output_is_rejected() -> None:
    registry, capabilities, caller_store, _, audit, _, _ = _build()

    boundary = InProcessTestExecutionBoundary()
    boundary.register_handler(
        "tool.test.echo",
        InvalidOutputTool(),
    )

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            build_runtime_tool_policy_rules(
                registry,
                capabilities,
            )
        ),
        StrictPermissionChecker(
            InMemoryApprovalStore(),
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    manager = ToolManager(
        registry=registry,
        capability_definitions=capabilities,
        caller_capabilities=caller_store,
        authorizer=authorizer,
        execution_boundary=boundary,
        audit=audit,
        max_payload_chars=1024,
        clock=lambda: NOW,
    )

    result = manager.execute(_request())

    assert result.error_code is ToolErrorCode.INVALID_OUTPUT


def test_audit_event_generated() -> None:
    *_, audit, gateway, _ = _build()

    gateway.submit(_request())

    assert audit.events


def test_sensitive_payload_not_present_in_audit() -> None:
    *_, audit, gateway, _ = _build()

    marker = "DO-NOT-AUDIT-THIS-SECRET"

    gateway.submit(
        _request(
            inputs=(
                ToolValue(
                    name="message",
                    value=marker,
                ),
            )
        )
    )

    assert marker not in repr(audit.events)


def test_ai_cannot_bypass_policy() -> None:
    registry, capabilities, caller_store, boundary, audit, _, _ = _build()

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            {
                "tool.test.echo": PolicyRule(
                    action_name="tool.test.echo",
                    category=ActionCategory.SENSITIVE,
                    required_permission=PermissionLevel.ADMIN,
                    deny_always=True,
                )
            }
        ),
        StrictPermissionChecker(
            InMemoryApprovalStore(),
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    manager = ToolManager(
        registry=registry,
        capability_definitions=capabilities,
        caller_capabilities=caller_store,
        authorizer=authorizer,
        execution_boundary=boundary,
        audit=audit,
        max_payload_chars=1024,
        clock=lambda: NOW,
    )

    result = manager.execute(
        _request(
            caller=_identity(
                identity_type=IdentityType.AI_PROVIDER,
                permission=PermissionLevel.ADMIN,
            )
        )
    )

    assert result.status is ToolResultStatus.DENIED


def test_api_adapter_cannot_bypass_policy() -> None:
    registry, capabilities, caller_store, boundary, audit, _, _ = _build()

    caller_store.register(
        "apk-test",
        frozenset({ECHO_CAPABILITY}),
    )

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            {
                "tool.test.echo": PolicyRule(
                    action_name="tool.test.echo",
                    category=ActionCategory.SENSITIVE,
                    required_permission=PermissionLevel.ADMIN,
                    deny_always=True,
                )
            }
        ),
        StrictPermissionChecker(
            InMemoryApprovalStore(),
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    manager = ToolManager(
        registry=registry,
        capability_definitions=capabilities,
        caller_capabilities=caller_store,
        authorizer=authorizer,
        execution_boundary=boundary,
        audit=audit,
        max_payload_chars=1024,
        clock=lambda: NOW,
    )

    api_request = ApiRequest(
        protocol_version="1.0",
        request_id="api-tool-request",
        client_id="apk-test",
        session_id="test-session",
        timestamp=NOW,
        action="tool.test.echo",
        payload=ApiPayload(
            (
                ApiParameter(
                    name="message",
                    value="hello",
                ),
            )
        ),
    )

    request = ApiToolRequestBuilder().build(
        api_request=api_request,
        caller=_identity(
            principal_id="apk-test",
            identity_type=IdentityType.SERVICE,
            permission=PermissionLevel.ADMIN,
        ),
    )

    result = manager.execute(request)

    assert result.status is ToolResultStatus.DENIED


def test_provider_builder_does_not_execute_tool() -> None:
    request = ProviderToolRequestBuilder().build(
        protocol_version="1.0",
        request_id="provider-tool-request",
        caller=_identity(),
        tool_id="tool.test.echo",
        timestamp=NOW,
        inputs=(
            ToolValue(
                name="message",
                value="hello",
            ),
        ),
    )

    assert isinstance(request, ToolRequest)


def test_provider_has_no_direct_tool_runtime_access() -> None:
    source = inspect.getsource(deepseek_provider_module)

    assert "tool_runtime" not in source
    assert "ToolGateway" not in source
    assert "ToolManager" not in source


def test_unknown_capability_rejected() -> None:
    registry, capabilities, caller_store, boundary, audit, _, _ = _build()

    registry.unregister("tool.test.echo")
    registry.register(
        _echo_contract(
            capability="tool.test.unknown"
        )
    )

    caller_store.grant(
        "ai-test",
        "tool.test.unknown",
    )

    authorizer = SecurityAuthorizer(
        RulePolicyEngine({}),
        StrictPermissionChecker(
            InMemoryApprovalStore(),
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    manager = ToolManager(
        registry=registry,
        capability_definitions=capabilities,
        caller_capabilities=caller_store,
        authorizer=authorizer,
        execution_boundary=boundary,
        audit=audit,
        max_payload_chars=1024,
        clock=lambda: NOW,
    )

    result = manager.execute(_request())

    assert result.error_code is ToolErrorCode.UNKNOWN_CAPABILITY


def test_disabled_tool_rejected() -> None:
    *_, gateway, _ = _build(
        echo_availability=ToolAvailability.DISABLED
    )

    result = gateway.submit(_request())

    assert result.status is ToolResultStatus.DISABLED


class BrokenBoundary:
    @property
    def name(self) -> str:
        return "broken-test-boundary"

    def execute(self, tool, inputs):
        raise ExecutionBoundaryError(
            "intentional boundary failure"
        )


def test_execution_boundary_failure_is_safe() -> None:
    registry, capabilities, caller_store, _, audit, _, _ = _build()

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            build_runtime_tool_policy_rules(
                registry,
                capabilities,
            )
        ),
        StrictPermissionChecker(
            InMemoryApprovalStore(),
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    manager = ToolManager(
        registry=registry,
        capability_definitions=capabilities,
        caller_capabilities=caller_store,
        authorizer=authorizer,
        execution_boundary=BrokenBoundary(),
        audit=audit,
        max_payload_chars=1024,
        clock=lambda: NOW,
    )

    result = manager.execute(_request())

    assert result.status is ToolResultStatus.BOUNDARY_ERROR


def test_runtime_contains_no_arbitrary_execution_api() -> None:
    import tool_runtime.execution as execution_module
    import tool_runtime.manager as manager_module

    source = (
        inspect.getsource(execution_module)
        + inspect.getsource(manager_module)
    )
    tree = ast.parse(source)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".", 1)[0] != "subprocess"

        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            assert module.split(".", 1)[0] != "subprocess"

        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec"}

            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
            ):
                assert not (
                    node.func.value.id == "os"
                    and node.func.attr == "system"
                )

            for keyword in node.keywords:
                if (
                    keyword.arg == "shell"
                    and isinstance(keyword.value, ast.Constant)
                ):
                    assert keyword.value.value is not True

        if isinstance(node, ast.Constant) and isinstance(
            node.value,
            str,
        ):
            assert "/var/run/docker.sock" not in node.value
