"""PHASE 12 end-to-end controlled application launch tests."""

from datetime import UTC, datetime, timedelta

from agents.audit import InMemoryAgentAuditSink
from agents.authentication import AgentAuthenticationResult
from agents.capabilities import CapabilityRegistry
from agents.identity import AgentRecord, AgentRegistry, AgentStatus
from agents.manager import AgentToolManager
from agents.transport import AgentTransport
from home_server.audit import InMemoryHomeServerAuditSink
from home_server.contracts import ControllerAuthenticationMetadata
from home_server.controlled_actions import (
    ControlledActionStatus,
    ControlledPcActionRequest,
    ControlledPcActionRouter,
)
from home_server.controller_auth import (
    ControllerAuthenticationResult,
    ControllerRecord,
    ControllerRegistry,
    ControllerStatus,
)
from home_server.identity import ServerIdentity
from home_server.replay import InMemoryReplayStore
from home_server.tool_bridge import bridge_safe_tool
from home_server.transport import (
    SecureRemoteAgentTransport,
    SecureTransportConfiguration,
    SecureTransportMode,
)
from interfaces.agent import (
    AgentAuthenticationMetadata,
    AgentRequest,
    AgentResponse,
)
from interfaces.security import (
    ApprovalRecord,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from policy.engine import RulePolicyEngine
from safe_tools.applications import ApplicationLaunchBackend
from safe_tools.catalog import APP_LAUNCH, register_safe_tools
from safe_tools.execution import SafeInProcessExecutionBoundary
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker
from tool_runtime.contracts import ToolValue
from tool_runtime.registry import ToolRegistry as RuntimeToolRegistry
from tools.policy import build_tool_policy_rules
from tools.registry import ToolRegistry as AgentToolRegistry

NOW = datetime(
    2026,
    9,
    19,
    12,
    0,
    tzinfo=UTC,
)

SERVER_ID = "orvyn-home"
SERVER_CREDENTIAL = "server-credential"
AGENT_ID = "PC-01"
AGENT_CREDENTIAL = "credential-PC-01"


class RecordingApplicationBackend(ApplicationLaunchBackend):
    def __init__(self) -> None:
        self.application_ids: list[str] = []

    def launch(self, application_id: str) -> bool:
        self.application_ids.append(application_id)
        return True


class TestAgentAuthenticator:
    def authenticate(
        self,
        request: AgentRequest,
        record: AgentRecord,
    ) -> AgentAuthenticationResult:
        if request.authentication.credential_id != record.credential_id:
            return AgentAuthenticationResult(
                authenticated=False,
                agent_id=None,
                reason="credential mismatch",
            )

        return AgentAuthenticationResult(
            authenticated=True,
            agent_id=request.agent_id,
            reason="test agent authenticated",
        )


class TestControllerAuthenticator:
    def authenticate(
        self,
        request,
        record: ControllerRecord,
    ) -> ControllerAuthenticationResult:
        if (
            request.controller_authentication.credential_id
            != record.credential_id
        ):
            return ControllerAuthenticationResult(
                authenticated=False,
                controller_id=None,
                reason="controller credential mismatch",
            )

        return ControllerAuthenticationResult(
            authenticated=True,
            controller_id=request.controller_id,
            reason="test controller authenticated",
        )


class DirectSandbox:
    def execute(
        self,
        tool,
        request,
        transport: AgentTransport,
    ) -> AgentResponse:
        return tool.handler.execute(
            request,
            transport,
            timeout_seconds=tool.timeout_seconds,
        )


def _identity() -> RequestIdentity:
    return RequestIdentity(
        principal_id="owner",
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.SENSITIVE,
    )


def _agent_authentication() -> AgentAuthenticationMetadata:
    return AgentAuthenticationMetadata(
        scheme="test",
        credential_id=AGENT_CREDENTIAL,
        assertion_id="agent-assertion",
    )


def _controller_authentication(
    request_id: str,
) -> ControllerAuthenticationMetadata:
    return ControllerAuthenticationMetadata(
        scheme="test",
        credential_id=SERVER_CREDENTIAL,
        assertion_id=f"controller-{request_id}",
    )


def _build():
    backend = RecordingApplicationBackend()

    agents = AgentRegistry()
    agents.register(
        AgentRecord(
            agent_id=AGENT_ID,
            credential_id=AGENT_CREDENTIAL,
            status=AgentStatus.AUTHORIZED,
            granted_capabilities=frozenset(
                {APP_LAUNCH}
            ),
        )
    )

    controllers = ControllerRegistry()
    controllers.register(
        ControllerRecord(
            controller_id=SERVER_ID,
            credential_id=SERVER_CREDENTIAL,
            status=ControllerStatus.AUTHORIZED,
        )
    )

    capabilities = CapabilityRegistry()
    runtime_tools = RuntimeToolRegistry()
    execution_boundary = SafeInProcessExecutionBoundary()

    contracts = register_safe_tools(
        registry=runtime_tools,
        capabilities=capabilities,
        boundary=execution_boundary,
        application_backend=backend,
    )

    app_contract = next(
        contract
        for contract in contracts
        if contract.tool_id == APP_LAUNCH
    )

    agent_tools = AgentToolRegistry()
    agent_tools.register(
        bridge_safe_tool(app_contract)
    )

    from agents.remote_endpoint import RemoteAgentEndpoint

    remote_audit = InMemoryHomeServerAuditSink()

    endpoint = RemoteAgentEndpoint(
        local_agent_id=AGENT_ID,
        protocol_version="1.0",
        agents=agents,
        controllers=controllers,
        controller_authenticator=TestControllerAuthenticator(),
        tools=runtime_tools,
        execution_boundary=execution_boundary,
        replay=InMemoryReplayStore(),
        audit=remote_audit,
        clock=lambda: NOW,
    )

    transport = SecureRemoteAgentTransport(
        server=ServerIdentity(
            server_id=SERVER_ID,
            protocol_version="1.0",
        ),
        controller_authentication_factory=(
            _controller_authentication
        ),
        endpoint=endpoint,
        configuration=SecureTransportConfiguration(
            mode=SecureTransportMode.LOCAL_LAN,
        ),
        clock=lambda: NOW,
    )

    approvals = InMemoryApprovalStore()

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            build_tool_policy_rules(
                agent_tools,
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

    manager = AgentToolManager(
        agents=agents,
        capabilities=capabilities,
        tools=agent_tools,
        authenticator=TestAgentAuthenticator(),
        authorizer=authorizer,
        sandbox=DirectSandbox(),
        transport=transport,
        audit=InMemoryAgentAuditSink(),
        clock=lambda: NOW,
    )

    router = ControlledPcActionRouter(
        controller_id=SERVER_ID,
        manager=manager,
        clock=lambda: NOW,
    )

    return router, backend, approvals, remote_audit


def _request(
    *,
    request_id: str,
    approval_id: str | None,
    application_id: str = "browser",
) -> ControlledPcActionRequest:
    return ControlledPcActionRequest(
        protocol_version="1.0",
        request_id=request_id,
        controller_id=SERVER_ID,
        agent_id=AGENT_ID,
        tool_id=APP_LAUNCH,
        capability=APP_LAUNCH,
        target=application_id,
        payload=(
            ToolValue(
                name="application_id",
                value=application_id,
            ),
        ),
        created_at=NOW - timedelta(milliseconds=100),
        expires_at=NOW + timedelta(seconds=30),
        agent_authentication=_agent_authentication(),
        approval_id=approval_id,
    )


def _approve(
    approvals: InMemoryApprovalStore,
    *,
    request_id: str,
) -> str:
    approval_id = f"approval-{request_id}"

    approvals.add(
        ApprovalRecord(
            approval_id=approval_id,
            request_id=request_id,
            action_name=APP_LAUNCH,
            approved_by="human-owner",
            approver_type=IdentityType.USER,
            granted_permission=PermissionLevel.SENSITIVE,
            expires_at=NOW + timedelta(minutes=5),
        )
    )

    return approval_id


def test_app_launch_without_approval_is_rejected() -> None:
    router, backend, _, remote_audit = _build()

    result = router.execute(
        _request(
            request_id="app-no-approval",
            approval_id=None,
        ),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.REJECTED
    assert backend.application_ids == []
    assert remote_audit.events == ()


def test_app_launch_with_valid_approval_executes() -> None:
    router, backend, approvals, remote_audit = _build()

    request_id = "app-approved"

    approval_id = _approve(
        approvals,
        request_id=request_id,
    )

    result = router.execute(
        _request(
            request_id=request_id,
            approval_id=approval_id,
        ),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.COMPLETED
    assert backend.application_ids == ["browser"]
    assert ToolValue(
        name="launched",
        value=True,
    ) in result.result
    assert remote_audit.events


def test_unknown_application_id_fails_closed() -> None:
    router, backend, approvals, _ = _build()

    request_id = "app-unknown"

    approval_id = _approve(
        approvals,
        request_id=request_id,
    )

    result = router.execute(
        _request(
            request_id=request_id,
            approval_id=approval_id,
            application_id="unknown-app",
        ),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.REJECTED
    assert backend.application_ids == []
