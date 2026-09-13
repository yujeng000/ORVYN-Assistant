"""PHASE 8 safe tool catalog."""

from agents.capabilities import (
    CapabilityDefinition,
    CapabilityRegistry,
    CapabilityRisk,
)
from interfaces.security import PermissionLevel
from safe_tools.applications import (
    ApplicationLaunchTool,
    ApplicationToolConfig,
    ValidationOnlyApplicationBackend,
)
from safe_tools.browser import (
    BrowserToolConfig,
    BrowserUrlOpenTool,
    ValidationOnlyBrowserBackend,
)
from safe_tools.execution import SafeInProcessExecutionBoundary
from safe_tools.system_info import SystemInformationTool
from tool_runtime.contracts import (
    ToolContract,
    ToolExecutionMode,
    ToolFieldKind,
    ToolFieldSpec,
)
from tool_runtime.registry import ToolRegistry

BROWSER_OPEN = "browser.open"
APP_LAUNCH = "app.launch"
SYSTEM_INFO = "system.info"


def register_safe_tools(
    *,
    registry: ToolRegistry,
    capabilities: CapabilityRegistry,
    boundary: SafeInProcessExecutionBoundary,
) -> tuple[ToolContract, ...]:
    definitions = (
        _browser_contract(),
        _application_contract(),
        _system_info_contract(),
    )

    capability_definitions = (
        CapabilityDefinition(
            name=BROWSER_OPEN,
            risk_level=CapabilityRisk.MEDIUM,
            required_permission=PermissionLevel.SENSITIVE,
            approval_required=True,
        ),
        CapabilityDefinition(
            name=APP_LAUNCH,
            risk_level=CapabilityRisk.MEDIUM,
            required_permission=PermissionLevel.SENSITIVE,
            approval_required=True,
        ),
        CapabilityDefinition(
            name=SYSTEM_INFO,
            risk_level=CapabilityRisk.LOW,
            required_permission=PermissionLevel.BASIC,
            approval_required=False,
        ),
    )

    for capability in capability_definitions:
        capabilities.register(capability)

    for tool in definitions:
        registry.register(tool)

    boundary.register_handler(
        BROWSER_OPEN,
        BrowserUrlOpenTool(
            config=BrowserToolConfig(
                allowed_hosts=frozenset(
                    {
                        "youtube.com",
                        "www.youtube.com",
                    }
                )
            ),
            backend=ValidationOnlyBrowserBackend(),
        ),
    )

    boundary.register_handler(
        APP_LAUNCH,
        ApplicationLaunchTool(
            config=ApplicationToolConfig(
                allowed_application_ids=frozenset(
                    {
                        "browser",
                        "vscode",
                    }
                )
            ),
            backend=ValidationOnlyApplicationBackend(),
        ),
    )

    boundary.register_handler(
        SYSTEM_INFO,
        SystemInformationTool(),
    )

    return definitions


def _browser_contract() -> ToolContract:
    return ToolContract(
        tool_id=BROWSER_OPEN,
        name="Allowlisted Browser URL",
        version="1.0",
        description=(
            "Validates an allowlisted HTTP/HTTPS URL. "
            "Desktop launch is not enabled in PHASE 8."
        ),
        capability=BROWSER_OPEN,
        input_schema=(
            ToolFieldSpec(
                name="url",
                kind=ToolFieldKind.STRING,
            ),
        ),
        output_schema=(
            ToolFieldSpec(
                name="url",
                kind=ToolFieldKind.STRING,
            ),
            ToolFieldSpec(
                name="opened",
                kind=ToolFieldKind.BOOLEAN,
            ),
            ToolFieldSpec(
                name="mode",
                kind=ToolFieldKind.STRING,
            ),
        ),
        risk_level=CapabilityRisk.MEDIUM,
        execution_mode=ToolExecutionMode.SAFE_IN_PROCESS,
        required_permission=PermissionLevel.SENSITIVE,
        approval_required=True,
        timeout_ms=1000,
    )


def _application_contract() -> ToolContract:
    return ToolContract(
        tool_id=APP_LAUNCH,
        name="Allowlisted Application Launch",
        version="1.0",
        description=(
            "Validates an allowlisted application ID. "
            "Host process launch is not enabled in PHASE 8."
        ),
        capability=APP_LAUNCH,
        input_schema=(
            ToolFieldSpec(
                name="application_id",
                kind=ToolFieldKind.STRING,
            ),
        ),
        output_schema=(
            ToolFieldSpec(
                name="application_id",
                kind=ToolFieldKind.STRING,
            ),
            ToolFieldSpec(
                name="launched",
                kind=ToolFieldKind.BOOLEAN,
            ),
            ToolFieldSpec(
                name="mode",
                kind=ToolFieldKind.STRING,
            ),
        ),
        risk_level=CapabilityRisk.MEDIUM,
        execution_mode=ToolExecutionMode.SAFE_IN_PROCESS,
        required_permission=PermissionLevel.SENSITIVE,
        approval_required=True,
        timeout_ms=1000,
    )


def _system_info_contract() -> ToolContract:
    return ToolContract(
        tool_id=SYSTEM_INFO,
        name="Safe System Information",
        version="1.0",
        description="Returns minimal read-only ORVYN runtime information.",
        capability=SYSTEM_INFO,
        input_schema=(),
        output_schema=(
            ToolFieldSpec(
                name="os_family",
                kind=ToolFieldKind.STRING,
            ),
            ToolFieldSpec(
                name="orvyn_version",
                kind=ToolFieldKind.STRING,
            ),
            ToolFieldSpec(
                name="runtime_status",
                kind=ToolFieldKind.STRING,
            ),
            ToolFieldSpec(
                name="cpu_count",
                kind=ToolFieldKind.INTEGER,
            ),
            ToolFieldSpec(
                name="memory_total_bytes",
                kind=ToolFieldKind.INTEGER,
            ),
        ),
        risk_level=CapabilityRisk.LOW,
        execution_mode=ToolExecutionMode.SAFE_IN_PROCESS,
        required_permission=PermissionLevel.BASIC,
        approval_required=False,
        timeout_ms=1000,
    )
