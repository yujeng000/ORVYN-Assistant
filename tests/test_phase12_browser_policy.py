"""PHASE 12 browser URL policy and canonical capability tests."""

import ast
import inspect

import pytest

import safe_tools.url_policy as url_policy_module
from agents.capabilities import (
    CapabilityRegistry,
    CapabilityRisk,
)
from interfaces.security import PermissionLevel
from safe_tools.browser import (
    BrowserUrlOpenTool,
    ValidationOnlyBrowserBackend,
)
from safe_tools.catalog import (
    BROWSER_OPEN,
    BROWSER_OPEN_URL,
    register_safe_tools,
)
from safe_tools.execution import SafeInProcessExecutionBoundary
from safe_tools.url_policy import AllowlistBrowserUrlPolicy
from tool_runtime.contracts import ToolValue
from tool_runtime.execution import ToolInputValidationError
from tool_runtime.registry import ToolRegistry


def _policy(
    *,
    schemes: frozenset[str] = frozenset({"https"}),
) -> AllowlistBrowserUrlPolicy:
    return AllowlistBrowserUrlPolicy(
        allowed_hosts=frozenset(
            {
                "youtube.com",
                "www.youtube.com",
            }
        ),
        allowed_schemes=schemes,
    )


def test_https_url_is_authorized_and_normalized() -> None:
    result = _policy().authorize(
        "HTTPS://WWW.YouTube.com/watch?v=1"
    )

    assert result == (
        "https://www.youtube.com/watch?v=1"
    )


def test_http_url_is_allowed_only_when_policy_enables_it() -> None:
    policy = _policy(
        schemes=frozenset(
            {
                "http",
                "https",
            }
        ),
    )

    assert policy.authorize(
        "http://youtube.com/"
    ) == "http://youtube.com/"


def test_http_url_is_rejected_when_policy_disables_it() -> None:
    with pytest.raises(ToolInputValidationError):
        _policy().authorize(
            "http://youtube.com/"
        )


@pytest.mark.parametrize(
    "url",
    (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/plain,test",
        "vbscript:msgbox(1)",
    ),
)
def test_dangerous_url_schemes_are_rejected(
    url: str,
) -> None:
    with pytest.raises(ToolInputValidationError):
        _policy(
            schemes=frozenset(
                {
                    "http",
                    "https",
                }
            ),
        ).authorize(url)


def test_non_allowlisted_domain_is_rejected() -> None:
    with pytest.raises(ToolInputValidationError):
        _policy().authorize(
            "https://youtube.com.evil.example/"
        )


def test_url_credentials_are_rejected() -> None:
    with pytest.raises(ToolInputValidationError):
        _policy().authorize(
            "https://user:secret@youtube.com/"
        )


def test_browser_tool_uses_injected_url_policy() -> None:
    tool = BrowserUrlOpenTool(
        config=AllowlistBrowserUrlPolicy(
            allowed_hosts=frozenset(
                {
                    "google.com",
                }
            ),
            allowed_schemes=frozenset(
                {
                    "https",
                }
            ),
        ),
        backend=ValidationOnlyBrowserBackend(),
    )

    output = tool.execute(
        (
            ToolValue(
                name="url",
                value="https://google.com/",
            ),
        )
    )

    assert ToolValue(
        name="opened",
        value=False,
    ) in output

    with pytest.raises(ToolInputValidationError):
        tool.execute(
            (
                ToolValue(
                    name="url",
                    value="https://youtube.com/",
                ),
            )
        )


def test_phase8_registration_remains_backward_compatible() -> None:
    registry = ToolRegistry()
    capabilities = CapabilityRegistry()
    boundary = SafeInProcessExecutionBoundary()

    definitions = register_safe_tools(
        registry=registry,
        capabilities=capabilities,
        boundary=boundary,
    )

    ids = {
        contract.tool_id
        for contract in definitions
    }

    assert BROWSER_OPEN in ids
    assert BROWSER_OPEN_URL not in ids


def test_phase12_registration_adds_canonical_browser_open_url() -> None:
    registry = ToolRegistry()
    capabilities = CapabilityRegistry()
    boundary = SafeInProcessExecutionBoundary()

    definitions = register_safe_tools(
        registry=registry,
        capabilities=capabilities,
        boundary=boundary,
        browser_policy=AllowlistBrowserUrlPolicy(
            allowed_hosts=frozenset(
                {
                    "google.com",
                }
            ),
            allowed_schemes=frozenset(
                {
                    "https",
                }
            ),
        ),
        include_browser_open_url=True,
    )

    contracts = {
        contract.tool_id: contract
        for contract in definitions
    }

    assert BROWSER_OPEN in contracts
    assert BROWSER_OPEN_URL in contracts

    canonical = contracts[BROWSER_OPEN_URL]

    assert canonical.risk_level is CapabilityRisk.LOW
    assert (
        canonical.required_permission
        is PermissionLevel.BASIC
    )
    assert canonical.approval_required is False

    capability = capabilities.get(
        BROWSER_OPEN_URL
    )

    assert capability is not None
    assert capability.risk_level is CapabilityRisk.LOW
    assert (
        capability.required_permission
        is PermissionLevel.BASIC
    )
    assert capability.approval_required is False

    output = boundary.execute(
        canonical,
        (
            ToolValue(
                name="url",
                value="https://google.com/",
            ),
        ),
    )

    assert ToolValue(
        name="opened",
        value=False,
    ) in output


def test_legacy_browser_security_contract_is_unchanged() -> None:
    registry = ToolRegistry()
    capabilities = CapabilityRegistry()
    boundary = SafeInProcessExecutionBoundary()

    definitions = register_safe_tools(
        registry=registry,
        capabilities=capabilities,
        boundary=boundary,
        include_browser_open_url=True,
    )

    contracts = {
        contract.tool_id: contract
        for contract in definitions
    }

    legacy = contracts[BROWSER_OPEN]

    assert legacy.risk_level is CapabilityRisk.MEDIUM
    assert (
        legacy.required_permission
        is PermissionLevel.SENSITIVE
    )
    assert legacy.approval_required is True


def test_url_policy_has_no_shell_execution_primitives() -> None:
    tree = ast.parse(
        inspect.getsource(
            url_policy_module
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
                and isinstance(
                    node.func.value,
                    ast.Name,
                )
            ):
                assert not (
                    node.func.value.id == "os"
                    and node.func.attr == "system"
                )
