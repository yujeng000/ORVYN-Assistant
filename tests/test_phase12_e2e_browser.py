"""PHASE 12 end-to-end controlled browser routing tests."""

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
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from policy.engine import RulePolicyEngine
from safe_tools.browser import BrowserOpenBackend
from safe_tools.catalog import (
    BROWSER_OPEN_URL,
    register_safe_tools,
)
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


class RecordingBrowserBackend(BrowserOpenBackend):
    def __init__(self) -> None:
        self.urls: list[str] = []

    def open(self, url: str) -> bool:
        self.urls.append(url)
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
        permission_level=PermissionLevel.BASIC,
    )


def _agent_authentication(
    agent_id: str,
) -> AgentAuthenticationMetadata:
    return AgentAuthenticationMetadata(
        scheme="test",
        credential_id=f"credential-{agent_id}",
        assertion_id=f"assertion-{agent_id}",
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
    backend = RecordingBrowserBackend()

    agents = AgentRegistry()

    for agent_id in ("PC-01", "PC-02"):
        agents.register(
            AgentRecord(
                agent_id=agent_id,
                credential_id=f"credential-{agent_id}",
                status=AgentStatus.AUTHORIZED,
                granted_capabilities=frozenset(
                    {BROWSER_OPEN_URL}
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
        browser_backend=backend,
        include_browser_open_url=True,
    )

    browser_contract = next(
        contract
        for contract in contracts
        if contract.tool_id == BROWSER_OPEN_URL
    )

    agent_tools = AgentToolRegistry()
    agent_tools.register(
        bridge_safe_tool(browser_contract)
    )

    from agents.remote_endpoint import RemoteAgentEndpoint

    remote_audit = InMemoryHomeServerAuditSink()

    endpoint = RemoteAgentEndpoint(
        local_agent_id="PC-01",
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

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            build_tool_policy_rules(
                agent_tools,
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

    return router, backend, remote_audit


def _request(
    *,
    request_id: str = "browser-e2e-1",
    agent_id: str = "PC-01",
) -> ControlledPcActionRequest:
    url = "https://youtube.com/"

    return ControlledPcActionRequest(
        protocol_version="1.0",
        request_id=request_id,
        controller_id=SERVER_ID,
        agent_id=agent_id,
        tool_id=BROWSER_OPEN_URL,
        capability=BROWSER_OPEN_URL,
        target=url,
        payload=(
            ToolValue(
                name="url",
                value=url,
            ),
        ),
        created_at=NOW - timedelta(milliseconds=100),
        expires_at=NOW + timedelta(seconds=30),
        agent_authentication=_agent_authentication(
            agent_id
        ),
    )


def test_browser_open_url_full_internal_route() -> None:
    router, backend, remote_audit = _build()

    result = router.execute(
        _request(),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.COMPLETED
    assert backend.urls == [
        "https://youtube.com/"
    ]
    assert ToolValue(
        name="opened",
        value=True,
    ) in result.result

    assert remote_audit.events


def test_replay_request_is_denied() -> None:
    router, backend, _ = _build()

    request = _request(
        request_id="browser-replay",
    )

    first = router.execute(
        request,
        caller_identity=_identity(),
    )

    second = router.execute(
        request,
        caller_identity=_identity(),
    )

    assert first.status is ControlledActionStatus.COMPLETED
    assert second.status is ControlledActionStatus.REJECTED
    assert backend.urls == [
        "https://youtube.com/"
    ]


def test_pc01_endpoint_rejects_pc02_request() -> None:
    router, backend, _ = _build()

    result = router.execute(
        _request(
            request_id="browser-pc02",
            agent_id="PC-02",
        ),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.REJECTED
    assert backend.urls == []
