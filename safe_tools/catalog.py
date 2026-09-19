"""PHASE 8 safe tool catalog with PHASE 12 controlled extensions."""

from agents.capabilities import (
    CapabilityDefinition,
    CapabilityRegistry,
    CapabilityRisk,
)
from interfaces.security import PermissionLevel
from safe_tools.applications import (
    ApplicationLaunchBackend,
    ApplicationLaunchTool,
    ApplicationToolConfig,
    ValidationOnlyApplicationBackend,
)
from safe_tools.browser import (
    BrowserOpenBackend,
    BrowserToolConfig,
    BrowserUrlOpenTool,
    ValidationOnlyBrowserBackend,
)
from safe_tools.execution import SafeInProcessExecutionBoundary
from safe_tools.system_info import SystemInformationTool
from safe_tools.url_policy import BrowserUrlPolicy
from tool_runtime.contracts import (
    ToolContract,
    ToolExecutionMode,
    ToolFieldKind,
    ToolFieldSpec,
)
from tool_runtime.registry import ToolRegistry

BROWSER_OPEN = "browser.open"
BROWSER_OPEN_URL = "browser.open_url"
APP_LAUNCH = "app.launch"
SYSTEM_INFO = "system.info"


def register_safe_tools(
    *,
    registry: ToolRegistry,
    capabilities: CapabilityRegistry,
    boundary: SafeInProcessExecutionBoundary,
    browser_policy: BrowserUrlPolicy | None = None,
    browser_backend: BrowserOpenBackend | None = None,
    application_config: ApplicationToolConfig | None = None,
    application_backend: ApplicationLaunchBackend | None = None,
    include_browser_open_url: bool = False,
) -> tuple[ToolContract, ...]:
    effective_browser_policy = (
        browser_policy
        if browser_policy is not None
        else BrowserToolConfig(
            allowed_hosts=frozenset(
                {
                    "youtube.com",
                    "www.youtube.com",
                }
            )
        )
    )

    effective_browser_backend = (
        browser_backend
        if browser_backend is not None
        else ValidationOnlyBrowserBackend()
    )

    effective_application_config = (
        application_config
        if application_config is not None
        else ApplicationToolConfig(
            allowed_application_ids=frozenset(
                {
                    "browser",
                    "vscode",
                }
            )
        )
    )

    effective_application_backend = (
        application_backend
        if application_backend is not None
        else ValidationOnlyApplicationBackend()
    )

    definitions = [
        _browser_contract(),
    ]

    capability_definitions = [
        CapabilityDefinition(
            name=BROWSER_OPEN,
            risk_level=CapabilityRisk.MEDIUM,
            required_permission=PermissionLevel.SENSITIVE,
            approval_required=True,
        ),
    ]

    if include_browser_open_url:
        definitions.append(
            _browser_open_url_contract()
        )

        capability_definitions.append(
            CapabilityDefinition(
                name=BROWSER_OPEN_URL,
                risk_level=CapabilityRisk.LOW,
                required_permission=PermissionLevel.BASIC,
                approval_required=False,
            )
        )

    definitions.extend(
        (
            _application_contract(),
            _system_info_contract(),
        )
    )

    capability_definitions.extend(
        (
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
    )

    for capability in capability_definitions:
        capabilities.register(capability)

    for tool in definitions:
        registry.register(tool)

    boundary.register_handler(
        BROWSER_OPEN,
        BrowserUrlOpenTool(
            config=effective_browser_policy,
            backend=effective_browser_backend,
        ),
    )

    if include_browser_open_url:
        boundary.register_handler(
            BROWSER_OPEN_URL,
            BrowserUrlOpenTool(
                config=effective_browser_policy,
                backend=effective_browser_backend,
            ),
        )

    boundary.register_handler(
        APP_LAUNCH,
        ApplicationLaunchTool(
            config=effective_application_config,
            backend=effective_application_backend,
        ),
    )

    boundary.register_handler(
        SYSTEM_INFO,
        SystemInformationTool(),
    )

    return tuple(definitions)


def _browser_output_schema() -> tuple[ToolFieldSpec, ...]:
    return (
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
    )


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
        output_schema=_browser_output_schema(),
        risk_level=CapabilityRisk.MEDIUM,
        execution_mode=ToolExecutionMode.SAFE_IN_PROCESS,
        required_permission=PermissionLevel.SENSITIVE,
        approval_required=True,
        timeout_ms=1000,
    )


def _browser_open_url_contract() -> ToolContract:
    return ToolContract(
        tool_id=BROWSER_OPEN_URL,
        name="Controlled Browser Open URL",
        version="1.0",
        description=(
            "Opens one policy-authorized HTTP/HTTPS URL through "
            "a registered controlled browser backend."
        ),
        capability=BROWSER_OPEN_URL,
        input_schema=(
            ToolFieldSpec(
                name="url",
                kind=ToolFieldKind.STRING,
            ),
        ),
        output_schema=_browser_output_schema(),
        risk_level=CapabilityRisk.LOW,
        execution_mode=ToolExecutionMode.SAFE_IN_PROCESS,
        required_permission=PermissionLevel.BASIC,
        approval_required=False,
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
        description=(
            "Returns minimal read-only ORVYN runtime information."
        ),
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
