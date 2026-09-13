"""PHASE 8 safe real-tool foundation tests."""

import ast
import inspect
from datetime import UTC, datetime, timedelta

from agents.capabilities import (
    CapabilityRegistry,
)
from interfaces.security import (
    ActionCategory,
    ApprovalRecord,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from policy.engine import RulePolicyEngine
from policy.rules import PolicyRule
from safe_tools.catalog import (
    APP_LAUNCH,
    BROWSER_OPEN,
    SYSTEM_INFO,
    register_safe_tools,
)
from safe_tools.execution import SafeInProcessExecutionBoundary
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker
from tool_runtime.audit import InMemoryToolAuditSink
from tool_runtime.capabilities import CallerCapabilityStore
from tool_runtime.contracts import (
    ToolErrorCode,
    ToolRequest,
    ToolResultStatus,
    ToolValue,
)
from tool_runtime.gateway import ToolGateway
from tool_runtime.manager import ToolManager
from tool_runtime.policy import build_runtime_tool_policy_rules
from tool_runtime.registry import ToolRegistry

NOW = datetime(2026, 9, 13, 14, 0, tzinfo=UTC)


def _identity(
    *,
    permission: PermissionLevel = PermissionLevel.SENSITIVE,
) -> RequestIdentity:
    return RequestIdentity(
        principal_id="ai-safe-test",
        identity_type=IdentityType.AI_PROVIDER,
        permission_level=permission,
    )


def _build(
    *,
    grants: frozenset[str] = frozenset(
        {
            BROWSER_OPEN,
            APP_LAUNCH,
            SYSTEM_INFO,
        }
    ),
    policy_override=None,
):
    registry = ToolRegistry()
    capabilities = CapabilityRegistry()
    boundary = SafeInProcessExecutionBoundary()

    register_safe_tools(
        registry=registry,
        capabilities=capabilities,
        boundary=boundary,
    )

    caller_capabilities = CallerCapabilityStore()
    caller_capabilities.register(
        "ai-safe-test",
        grants,
    )

    approvals = InMemoryApprovalStore()

    rules = (
        policy_override
        if policy_override is not None
        else build_runtime_tool_policy_rules(
            registry,
            capabilities,
        )
    )

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(rules),
        StrictPermissionChecker(
            approvals,
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    audit = InMemoryToolAuditSink()

    manager = ToolManager(
        registry=registry,
        capability_definitions=capabilities,
        caller_capabilities=caller_capabilities,
        authorizer=authorizer,
        execution_boundary=boundary,
        audit=audit,
        max_payload_chars=4096,
        clock=lambda: NOW,
    )

    return (
        registry,
        capabilities,
        approvals,
        audit,
        ToolGateway(manager),
    )


def _approve(
    approvals: InMemoryApprovalStore,
    *,
    request_id: str,
    action: str,
) -> str:
    approval_id = f"approval-{request_id}"

    approvals.add(
        ApprovalRecord(
            approval_id=approval_id,
            request_id=request_id,
            action_name=action,
            approved_by="human-approver",
            approver_type=IdentityType.USER,
            granted_permission=PermissionLevel.SENSITIVE,
            expires_at=NOW + timedelta(minutes=5),
        )
    )

    return approval_id


def _request(
    *,
    request_id: str,
    tool_id: str,
    inputs: tuple[ToolValue, ...],
    approval_id: str | None = None,
    permission: PermissionLevel = PermissionLevel.SENSITIVE,
) -> ToolRequest:
    return ToolRequest(
        protocol_version="1.0",
        request_id=request_id,
        caller=_identity(permission=permission),
        tool_id=tool_id,
        timestamp=NOW,
        inputs=inputs,
        approval_id=approval_id,
    )


def test_valid_https_url() -> None:
    _, _, approvals, _, gateway = _build()
    request_id = "browser-https"

    result = gateway.submit(
        _request(
            request_id=request_id,
            tool_id=BROWSER_OPEN,
            inputs=(
                ToolValue(
                    name="url",
                    value="https://www.youtube.com/",
                ),
            ),
            approval_id=_approve(
                approvals,
                request_id=request_id,
                action=BROWSER_OPEN,
            ),
        )
    )

    assert result.status is ToolResultStatus.SUCCESS
    assert ToolValue(name="opened", value=False) in result.output


def test_valid_http_url() -> None:
    _, _, approvals, _, gateway = _build()
    request_id = "browser-http"

    result = gateway.submit(
        _request(
            request_id=request_id,
            tool_id=BROWSER_OPEN,
            inputs=(
                ToolValue(
                    name="url",
                    value="http://youtube.com/",
                ),
            ),
            approval_id=_approve(
                approvals,
                request_id=request_id,
                action=BROWSER_OPEN,
            ),
        )
    )

    assert result.status is ToolResultStatus.SUCCESS


def _invalid_browser_url(url: str, request_id: str) -> ToolResultStatus:
    _, _, approvals, _, gateway = _build()

    result = gateway.submit(
        _request(
            request_id=request_id,
            tool_id=BROWSER_OPEN,
            inputs=(ToolValue(name="url", value=url),),
            approval_id=_approve(
                approvals,
                request_id=request_id,
                action=BROWSER_OPEN,
            ),
        )
    )

    return result.status


def test_invalid_url() -> None:
    assert _invalid_browser_url(
        "not-a-url",
        "browser-invalid",
    ) is ToolResultStatus.INVALID_REQUEST


def test_javascript_scheme_rejected() -> None:
    assert _invalid_browser_url(
        "javascript:alert(1)",
        "browser-js",
    ) is ToolResultStatus.INVALID_REQUEST


def test_file_scheme_rejected() -> None:
    assert _invalid_browser_url(
        "file:///etc/passwd",
        "browser-file",
    ) is ToolResultStatus.INVALID_REQUEST


def test_data_scheme_rejected() -> None:
    assert _invalid_browser_url(
        "data:text/plain,test",
        "browser-data",
    ) is ToolResultStatus.INVALID_REQUEST


def test_malformed_url_rejected() -> None:
    assert _invalid_browser_url(
        "https://www.youtube.com:invalid/",
        "browser-malformed",
    ) is ToolResultStatus.INVALID_REQUEST


def test_oversized_url_rejected() -> None:
    assert _invalid_browser_url(
        "https://www.youtube.com/" + ("x" * 3000),
        "browser-large",
    ) is ToolResultStatus.INVALID_REQUEST


def test_non_allowlisted_domain_rejected() -> None:
    assert _invalid_browser_url(
        "https://youtube.com.evil.example/",
        "browser-host",
    ) is ToolResultStatus.INVALID_REQUEST


def test_shell_like_url_rejected() -> None:
    assert _invalid_browser_url(
        "https://youtube.com/;id",
        "browser-shell",
    ) is ToolResultStatus.INVALID_REQUEST


def test_unauthorized_browser_capability_rejected() -> None:
    _, _, approvals, _, gateway = _build(
        grants=frozenset({SYSTEM_INFO})
    )
    request_id = "browser-no-capability"

    result = gateway.submit(
        _request(
            request_id=request_id,
            tool_id=BROWSER_OPEN,
            inputs=(
                ToolValue(
                    name="url",
                    value="https://youtube.com/",
                ),
            ),
            approval_id=_approve(
                approvals,
                request_id=request_id,
                action=BROWSER_OPEN,
            ),
        )
    )

    assert result.status is ToolResultStatus.DENIED


def test_policy_denied_browser_request() -> None:
    deny_rules = {
        BROWSER_OPEN: PolicyRule(
            action_name=BROWSER_OPEN,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            deny_always=True,
        )
    }

    _, _, _, _, gateway = _build(
        policy_override=deny_rules
    )

    result = gateway.submit(
        _request(
            request_id="browser-policy-deny",
            tool_id=BROWSER_OPEN,
            inputs=(
                ToolValue(
                    name="url",
                    value="https://youtube.com/",
                ),
            ),
            permission=PermissionLevel.SENSITIVE,
        )
    )

    assert result.status is ToolResultStatus.DENIED


def test_registered_app_launch() -> None:
    _, _, approvals, _, gateway = _build()
    request_id = "app-browser"

    result = gateway.submit(
        _request(
            request_id=request_id,
            tool_id=APP_LAUNCH,
            inputs=(
                ToolValue(
                    name="application_id",
                    value="browser",
                ),
            ),
            approval_id=_approve(
                approvals,
                request_id=request_id,
                action=APP_LAUNCH,
            ),
        )
    )

    assert result.status is ToolResultStatus.SUCCESS
    assert ToolValue(name="launched", value=False) in result.output


def _invalid_app(
    application_id: str,
    request_id: str,
) -> ToolResultStatus:
    _, _, approvals, _, gateway = _build()

    result = gateway.submit(
        _request(
            request_id=request_id,
            tool_id=APP_LAUNCH,
            inputs=(
                ToolValue(
                    name="application_id",
                    value=application_id,
                ),
            ),
            approval_id=_approve(
                approvals,
                request_id=request_id,
                action=APP_LAUNCH,
            ),
        )
    )

    return result.status


def test_unknown_application_id_rejected() -> None:
    assert _invalid_app(
        "unknown-app",
        "app-unknown",
    ) is ToolResultStatus.INVALID_REQUEST


def test_arbitrary_executable_path_rejected() -> None:
    assert _invalid_app(
        "/usr/bin/bash",
        "app-path",
    ) is ToolResultStatus.INVALID_REQUEST


def test_arbitrary_command_rejected() -> None:
    assert _invalid_app(
        "bash -c id",
        "app-command",
    ) is ToolResultStatus.INVALID_REQUEST


def test_shell_injection_rejected() -> None:
    assert _invalid_app(
        "browser;id",
        "app-shell",
    ) is ToolResultStatus.INVALID_REQUEST


def test_arbitrary_arguments_rejected() -> None:
    _, _, approvals, _, gateway = _build()
    request_id = "app-arguments"

    result = gateway.submit(
        _request(
            request_id=request_id,
            tool_id=APP_LAUNCH,
            inputs=(
                ToolValue(
                    name="application_id",
                    value="browser",
                ),
                ToolValue(
                    name="arguments",
                    value="--unsafe",
                ),
            ),
            approval_id=_approve(
                approvals,
                request_id=request_id,
                action=APP_LAUNCH,
            ),
        )
    )

    assert result.status is ToolResultStatus.INVALID_REQUEST


def test_app_permission_denied() -> None:
    permission_rules = {
        APP_LAUNCH: PolicyRule(
            action_name=APP_LAUNCH,
            category=ActionCategory.SENSITIVE,
            required_permission=PermissionLevel.SENSITIVE,
            requires_approval=False,
        )
    }

    _, _, _, _, gateway = _build(
        policy_override=permission_rules
    )

    result = gateway.submit(
        _request(
            request_id="app-permission",
            tool_id=APP_LAUNCH,
            inputs=(
                ToolValue(
                    name="application_id",
                    value="browser",
                ),
            ),
            permission=PermissionLevel.BASIC,
        )
    )

    assert result.status is ToolResultStatus.DENIED
    assert result.error_code is ToolErrorCode.AUTHORIZATION_DENIED


def test_app_policy_denied_without_approval() -> None:
    _, _, _, _, gateway = _build()

    result = gateway.submit(
        _request(
            request_id="app-no-approval",
            tool_id=APP_LAUNCH,
            inputs=(
                ToolValue(
                    name="application_id",
                    value="browser",
                ),
            ),
        )
    )

    assert result.status is ToolResultStatus.DENIED


def test_valid_system_info() -> None:
    *_, gateway = _build()

    result = gateway.submit(
        _request(
            request_id="system-info",
            tool_id=SYSTEM_INFO,
            inputs=(),
            permission=PermissionLevel.BASIC,
        )
    )

    assert result.status is ToolResultStatus.SUCCESS

    names = {item.name for item in result.output}

    assert names == {
        "os_family",
        "orvyn_version",
        "runtime_status",
        "cpu_count",
        "memory_total_bytes",
    }


def test_system_info_has_no_secret_exposure() -> None:
    *_, gateway = _build()

    result = gateway.submit(
        _request(
            request_id="system-secret",
            tool_id=SYSTEM_INFO,
            inputs=(),
            permission=PermissionLevel.BASIC,
        )
    )

    rendered = repr(result.output).lower()

    forbidden = (
        "api_key",
        "password",
        "private key",
        ".env",
        "cookie",
        "ssh",
    )

    for token in forbidden:
        assert token not in rendered


def test_system_info_source_has_no_write_operation() -> None:
    import safe_tools.system_info as system_info_module

    tree = ast.parse(
        inspect.getsource(system_info_module)
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in {
                    "open",
                    "exec",
                    "eval",
                }

            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
            ):
                assert not (
                    node.func.value.id == "os"
                    and node.func.attr
                    in {
                        "system",
                        "putenv",
                        "unsetenv",
                        "remove",
                        "unlink",
                        "rename",
                    }
                )


def test_unauthorized_system_info_rejected() -> None:
    *_, gateway = _build(
        grants=frozenset()
    )

    result = gateway.submit(
        _request(
            request_id="system-no-capability",
            tool_id=SYSTEM_INFO,
            inputs=(),
            permission=PermissionLevel.BASIC,
        )
    )

    assert result.error_code is ToolErrorCode.CAPABILITY_DENIED


def test_audit_generated() -> None:
    _, _, _, audit, gateway = _build()

    gateway.submit(
        _request(
            request_id="audit-system",
            tool_id=SYSTEM_INFO,
            inputs=(),
            permission=PermissionLevel.BASIC,
        )
    )

    assert audit.events


def test_sensitive_payload_not_logged() -> None:
    _, _, approvals, audit, gateway = _build()
    marker = "SECRET-MARKER-DO-NOT-LOG"
    request_id = "browser-audit"

    gateway.submit(
        _request(
            request_id=request_id,
            tool_id=BROWSER_OPEN,
            inputs=(
                ToolValue(
                    name="url",
                    value=(
                        "https://youtube.com/watch"
                        f"?q={marker}"
                    ),
                ),
            ),
            approval_id=_approve(
                approvals,
                request_id=request_id,
                action=BROWSER_OPEN,
            ),
        )
    )

    assert marker not in repr(audit.events)


def test_ai_cannot_execute_arbitrary_os_command() -> None:
    modules = []

    import safe_tools.applications as applications_module
    import safe_tools.browser as browser_module
    import safe_tools.execution as execution_module
    import safe_tools.system_info as system_info_module

    modules.extend(
        (
            applications_module,
            browser_module,
            execution_module,
            system_info_module,
        )
    )

    tree = ast.parse(
        "\n".join(
            inspect.getsource(module)
            for module in modules
        )
    )

    forbidden_imports = {
        "subprocess",
        "shlex",
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert (
                    alias.name.split(".", 1)[0]
                    not in forbidden_imports
                )

        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            assert (
                module.split(".", 1)[0]
                not in forbidden_imports
            )

        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in {
                    "exec",
                    "eval",
                }

            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
            ):
                assert not (
                    node.func.value.id == "os"
                    and node.func.attr == "system"
                )
