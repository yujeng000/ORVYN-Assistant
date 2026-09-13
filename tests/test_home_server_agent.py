"""PHASE 9 Home Server and controlled PC Agent tests."""

import inspect
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from agents.audit import InMemoryAgentAuditSink
from agents.capabilities import CapabilityRegistry
from agents.identity import (
    AgentRecord,
    AgentRegistry,
    AgentStatus,
)
from agents.manager import AgentToolManager
from agents.transport import (
    AgentTimeoutError,
    AgentTransport,
)
from home_server.audit import (
    HomeServerAuditEventType,
    InMemoryHomeServerAuditSink,
)
from home_server.contracts import (
    ControllerAuthenticationMetadata,
    RemoteToolRequest,
)
from home_server.controller_auth import (
    ControllerRecord,
    ControllerRegistry,
    ControllerStatus,
)
from home_server.directory import (
    AgentConnectionState,
    HomeServerAgentDirectory,
)
from home_server.identity import (
    ServerConfiguration,
    ServerIdentity,
)
from home_server.lifecycle import AgentLifecycleManager
from home_server.pairing import AgentPairingManager
from home_server.replay import InMemoryReplayStore
from home_server.testing import (
    StaticAgentAuthenticator,
    StaticControllerAuthenticator,
)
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
    AgentResponseStatus,
)
from interfaces.security import (
    ActionCategory,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from policy.engine import RulePolicyEngine
from policy.rules import PolicyRule
from safe_tools.catalog import (
    BROWSER_OPEN,
    SYSTEM_INFO,
    register_safe_tools,
)
from safe_tools.execution import SafeInProcessExecutionBoundary
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker
from tool_runtime.contracts import (
    ToolAvailability,
    ToolValue,
)
from tool_runtime.registry import ToolRegistry as RuntimeToolRegistry
from tools.registry import ToolRegistry

NOW = datetime(2026, 9, 13, 15, 0, tzinfo=UTC)

SERVER_ID = "orvyn-home"
SERVER_CREDENTIAL = "server-credential"
AGENT_ID = "pc-01"
AGENT_CREDENTIAL = "agent-credential"


def _server() -> ServerIdentity:
    return ServerIdentity(
        server_id=SERVER_ID,
        protocol_version="1.0",
    )


def _controller_auth(
    request_id: str,
) -> ControllerAuthenticationMetadata:
    return ControllerAuthenticationMetadata(
        scheme="test",
        credential_id=SERVER_CREDENTIAL,
        assertion_id=f"assert-{request_id}",
    )


def _agent_auth() -> AgentAuthenticationMetadata:
    return AgentAuthenticationMetadata(
        scheme="test",
        credential_id=AGENT_CREDENTIAL,
        assertion_id="agent-assertion",
    )


def _identity(
    *,
    permission: PermissionLevel = PermissionLevel.BASIC,
) -> RequestIdentity:
    return RequestIdentity(
        principal_id="ai-provider-test",
        identity_type=IdentityType.AI_PROVIDER,
        permission_level=permission,
    )


def _runtime(
    *,
    agent_status: AgentStatus = AgentStatus.AUTHORIZED,
    grants: frozenset[str] = frozenset({SYSTEM_INFO}),
):
    agents = AgentRegistry()
    agents.register(
        AgentRecord(
            agent_id=AGENT_ID,
            credential_id=AGENT_CREDENTIAL,
            status=agent_status,
            granted_capabilities=grants,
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

    runtime_tools = RuntimeToolRegistry()
    capabilities = CapabilityRegistry()
    boundary = SafeInProcessExecutionBoundary()

    contracts = register_safe_tools(
        registry=runtime_tools,
        capabilities=capabilities,
        boundary=boundary,
    )

    contracts_by_id = {
        contract.tool_id: contract
        for contract in contracts
    }

    audit = InMemoryHomeServerAuditSink()

    from agents.remote_endpoint import RemoteAgentEndpoint

    endpoint = RemoteAgentEndpoint(
        local_agent_id=AGENT_ID,
        protocol_version="1.0",
        agents=agents,
        controllers=controllers,
        controller_authenticator=StaticControllerAuthenticator(
            credential_id=SERVER_CREDENTIAL,
            assertion_prefix="assert-",
        ),
        tools=runtime_tools,
        execution_boundary=boundary,
        replay=InMemoryReplayStore(),
        audit=audit,
        clock=lambda: NOW,
    )

    return (
        agents,
        controllers,
        capabilities,
        runtime_tools,
        boundary,
        contracts_by_id,
        audit,
        endpoint,
    )


def _remote_request(
    *,
    request_id: str = "remote-1",
    agent_id: str = AGENT_ID,
    controller_id: str = SERVER_ID,
    tool_id: str = SYSTEM_INFO,
    capability: str = SYSTEM_INFO,
    timestamp: datetime = NOW - timedelta(seconds=1),
    expires_at: datetime = NOW + timedelta(seconds=30),
    payload: tuple[ToolValue, ...] = (),
    controller_credential: str = SERVER_CREDENTIAL,
) -> RemoteToolRequest:
    return RemoteToolRequest(
        protocol_version="1.0",
        request_id=request_id,
        controller_id=controller_id,
        agent_id=agent_id,
        tool_id=tool_id,
        capability=capability,
        timestamp=timestamp,
        expires_at=expires_at,
        controller_authentication=(
            ControllerAuthenticationMetadata(
                scheme="test",
                credential_id=controller_credential,
                assertion_id=f"assert-{request_id}",
            )
        ),
        agent_authentication=_agent_auth(),
        payload=payload,
    )


def _central_manager(
    *,
    agent_status: AgentStatus = AgentStatus.AUTHORIZED,
    grants: frozenset[str] = frozenset({SYSTEM_INFO}),
    policy_rule: PolicyRule | None = None,
    sandbox=None,
):
    (
        agents,
        _,
        capabilities,
        runtime_tools,
        _,
        contracts,
        remote_audit,
        endpoint,
    ) = _runtime(
        agent_status=agent_status,
        grants=grants,
    )

    agent_tools = ToolRegistry()
    agent_tools.register(
        bridge_safe_tool(contracts[SYSTEM_INFO])
    )

    rule = policy_rule or PolicyRule(
        action_name=SYSTEM_INFO,
        category=ActionCategory.READ_ONLY,
        required_permission=PermissionLevel.BASIC,
        requires_approval=False,
    )

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            {SYSTEM_INFO: rule}
        ),
        StrictPermissionChecker(
            InMemoryApprovalStore(),
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    transport = SecureRemoteAgentTransport(
        server=_server(),
        controller_authentication_factory=_controller_auth,
        endpoint=endpoint,
        configuration=SecureTransportConfiguration(
            mode=SecureTransportMode.LOCAL_LAN,
        ),
        clock=lambda: NOW,
    )

    actual_sandbox = (
        sandbox
        if sandbox is not None
        else DirectSandbox()
    )

    manager = AgentToolManager(
        agents=agents,
        capabilities=capabilities,
        tools=agent_tools,
        authenticator=StaticAgentAuthenticator(),
        authorizer=authorizer,
        sandbox=actual_sandbox,
        transport=transport,
        audit=InMemoryAgentAuditSink(),
        clock=lambda: NOW,
    )

    return manager, remote_audit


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


class TimeoutSandbox:
    def execute(
        self,
        tool,
        request,
        transport: AgentTransport,
    ) -> AgentResponse:
        raise AgentTimeoutError("test timeout")


class MustNotExecuteSandbox:
    def execute(
        self,
        tool,
        request,
        transport: AgentTransport,
    ) -> AgentResponse:
        raise AssertionError(
            "execution boundary must not be reached"
        )


def _agent_request(
    *,
    request_id: str = "agent-request-1",
) -> AgentRequest:
    return AgentRequest(
        protocol_version="1.0",
        request_id=request_id,
        agent_id=AGENT_ID,
        timestamp=NOW - timedelta(seconds=1),
        action=SYSTEM_INFO,
        requested_capability=SYSTEM_INFO,
        authentication=_agent_auth(),
        parameters={},
    )


def test_server_identity() -> None:
    identity = _server()

    configuration = ServerConfiguration(
        identity=identity,
        deployment_label="laptop-home-server",
    )

    assert configuration.identity.server_id == SERVER_ID
    assert configuration.identity.protocol_version == "1.0"


def test_agent_identity() -> None:
    agent = AgentRecord(
        agent_id=AGENT_ID,
        credential_id=AGENT_CREDENTIAL,
        status=AgentStatus.PENDING,
        granted_capabilities=frozenset(),
    )

    assert agent.agent_id == AGENT_ID
    assert agent.status is AgentStatus.PENDING


def test_discovery_does_not_authorize_agent() -> None:
    agents = AgentRegistry()
    directory = HomeServerAgentDirectory(agents)
    audit = InMemoryHomeServerAuditSink()

    lifecycle = AgentLifecycleManager(
        agents=agents,
        directory=directory,
        audit=audit,
        clock=lambda: NOW,
    )

    lifecycle.discovered("pc-discovered")

    assert agents.get("pc-discovered") is None
    assert (
        audit.events[-1].event_type
        is HomeServerAuditEventType.AGENT_DISCOVERED
    )


def test_pairing_starts_pending() -> None:
    agents = AgentRegistry()
    directory = HomeServerAgentDirectory(agents)
    audit = InMemoryHomeServerAuditSink()

    pairing = AgentPairingManager(
        agents=agents,
        directory=directory,
        audit=audit,
        clock=lambda: NOW,
    )

    pairing.request_pairing(
        agent_id=AGENT_ID,
        credential_id=AGENT_CREDENTIAL,
        device_name="Workstation",
        protocol_version="1.0",
    )

    record = agents.get(AGENT_ID)

    assert record is not None
    assert record.status is AgentStatus.PENDING
    assert not record.granted_capabilities


def test_pairing_approval_assigns_capability() -> None:
    agents = AgentRegistry()
    directory = HomeServerAgentDirectory(agents)
    audit = InMemoryHomeServerAuditSink()

    pairing = AgentPairingManager(
        agents=agents,
        directory=directory,
        audit=audit,
        clock=lambda: NOW,
    )

    pairing.request_pairing(
        agent_id=AGENT_ID,
        credential_id=AGENT_CREDENTIAL,
        device_name="Workstation",
        protocol_version="1.0",
    )

    pairing.approve(
        AGENT_ID,
        capabilities=frozenset({SYSTEM_INFO}),
    )

    record = agents.get(AGENT_ID)

    assert record is not None
    assert record.status is AgentStatus.AUTHORIZED
    assert SYSTEM_INFO in record.granted_capabilities


def test_agent_connection_state() -> None:
    agents = AgentRegistry()
    agents.register(
        AgentRecord(
            agent_id=AGENT_ID,
            credential_id=AGENT_CREDENTIAL,
            status=AgentStatus.AUTHORIZED,
            granted_capabilities=frozenset({SYSTEM_INFO}),
        )
    )

    directory = HomeServerAgentDirectory(agents)

    directory.register_metadata(
        agent_id=AGENT_ID,
        device_name="Workstation",
        protocol_version="1.0",
    )

    audit = InMemoryHomeServerAuditSink()

    lifecycle = AgentLifecycleManager(
        agents=agents,
        directory=directory,
        audit=audit,
        clock=lambda: NOW,
    )

    lifecycle.connected(AGENT_ID)

    view = directory.view(AGENT_ID)

    assert view is not None
    assert view.connection_state is AgentConnectionState.CONNECTED
    assert view.last_seen == NOW


def test_unknown_agent_denied() -> None:
    agents = AgentRegistry()

    controllers = ControllerRegistry()
    controllers.register(
        ControllerRecord(
            controller_id=SERVER_ID,
            credential_id=SERVER_CREDENTIAL,
            status=ControllerStatus.AUTHORIZED,
        )
    )

    runtime_tools = RuntimeToolRegistry()
    capabilities = CapabilityRegistry()
    boundary = SafeInProcessExecutionBoundary()

    register_safe_tools(
        registry=runtime_tools,
        capabilities=capabilities,
        boundary=boundary,
    )

    from agents.remote_endpoint import RemoteAgentEndpoint

    endpoint = RemoteAgentEndpoint(
        local_agent_id=AGENT_ID,
        protocol_version="1.0",
        agents=agents,
        controllers=controllers,
        controller_authenticator=StaticControllerAuthenticator(
            credential_id=SERVER_CREDENTIAL,
            assertion_prefix="assert-",
        ),
        tools=runtime_tools,
        execution_boundary=boundary,
        replay=InMemoryReplayStore(),
        audit=InMemoryHomeServerAuditSink(),
        clock=lambda: NOW,
    )

    result = endpoint.handle(_remote_request())

    assert result.status is AgentResponseStatus.DENIED


def test_pending_agent_denied() -> None:
    *_, endpoint = _runtime(
        agent_status=AgentStatus.PENDING
    )

    result = endpoint.handle(_remote_request())

    assert result.status is AgentResponseStatus.DENIED


def test_authorized_agent_accepted() -> None:
    *_, endpoint = _runtime()

    result = endpoint.handle(_remote_request())

    assert result.status is AgentResponseStatus.SUCCESS


def test_revoked_agent_denied() -> None:
    *_, endpoint = _runtime(
        agent_status=AgentStatus.REVOKED
    )

    result = endpoint.handle(_remote_request())

    assert result.status is AgentResponseStatus.DENIED


def test_offline_agent_denied() -> None:
    *_, endpoint = _runtime(
        agent_status=AgentStatus.OFFLINE
    )

    result = endpoint.handle(_remote_request())

    assert result.status is AgentResponseStatus.DENIED


def test_capability_allow() -> None:
    *_, endpoint = _runtime(
        grants=frozenset({SYSTEM_INFO})
    )

    result = endpoint.handle(_remote_request())

    assert result.status is AgentResponseStatus.SUCCESS


def test_capability_deny() -> None:
    *_, endpoint = _runtime(
        grants=frozenset()
    )

    result = endpoint.handle(_remote_request())

    assert result.status is AgentResponseStatus.DENIED


def test_capability_mismatch_denied() -> None:
    *_, endpoint = _runtime(
        grants=frozenset(
            {
                SYSTEM_INFO,
                BROWSER_OPEN,
            }
        )
    )

    result = endpoint.handle(
        _remote_request(
            capability=BROWSER_OPEN,
        )
    )

    assert result.status is AgentResponseStatus.DENIED


def test_controller_authentication_denied() -> None:
    *_, endpoint = _runtime()

    request = _remote_request(
        controller_credential="wrong-credential"
    )

    result = endpoint.handle(request)

    assert result.status is AgentResponseStatus.DENIED


def test_policy_deny_before_agent_execution() -> None:
    manager, _ = _central_manager(
        policy_rule=PolicyRule(
            action_name=SYSTEM_INFO,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
            deny_always=True,
        ),
        sandbox=MustNotExecuteSandbox(),
    )

    result = manager.execute(
        _agent_request(),
        caller_identity=_identity(),
    )

    assert result.status is AgentResponseStatus.DENIED


def test_permission_deny() -> None:
    manager, _ = _central_manager(
        sandbox=MustNotExecuteSandbox(),
    )

    result = manager.execute(
        _agent_request(),
        caller_identity=_identity(
            permission=PermissionLevel.NONE
        ),
    )

    assert result.status is AgentResponseStatus.DENIED


def test_malformed_remote_request_denied() -> None:
    *_, endpoint = _runtime()

    result = endpoint.handle(
        {"invalid": "request"}
    )

    assert result.status is AgentResponseStatus.DENIED


def test_future_timestamp_denied() -> None:
    *_, endpoint = _runtime()

    result = endpoint.handle(
        _remote_request(
            timestamp=NOW + timedelta(seconds=5),
            expires_at=NOW + timedelta(seconds=30),
        )
    )

    assert result.status is AgentResponseStatus.DENIED


def test_expired_request_denied() -> None:
    *_, endpoint = _runtime()

    result = endpoint.handle(
        _remote_request(
            timestamp=NOW - timedelta(seconds=30),
            expires_at=NOW - timedelta(seconds=1),
        )
    )

    assert result.status is AgentResponseStatus.DENIED


def test_replay_request_denied() -> None:
    *_, endpoint = _runtime()

    request = _remote_request(
        request_id="replay-request"
    )

    first = endpoint.handle(request)
    second = endpoint.handle(request)

    assert first.status is AgentResponseStatus.SUCCESS
    assert second.status is AgentResponseStatus.DENIED


def test_unknown_tool_denied() -> None:
    *_, endpoint = _runtime()

    result = endpoint.handle(
        _remote_request(
            tool_id="tool.unknown",
            capability="tool.unknown",
        )
    )

    assert result.status is AgentResponseStatus.DENIED


def test_disabled_tool_denied() -> None:
    (
        _,
        _,
        _,
        tools,
        _,
        contracts,
        _,
        endpoint,
    ) = _runtime()

    tools.unregister(SYSTEM_INFO)

    tools.register(
        replace(
            contracts[SYSTEM_INFO],
            availability=ToolAvailability.DISABLED,
        )
    )

    result = endpoint.handle(_remote_request())

    assert result.status is AgentResponseStatus.DENIED


def test_timeout_is_safe() -> None:
    manager, _ = _central_manager(
        sandbox=TimeoutSandbox(),
    )

    result = manager.execute(
        _agent_request(),
        caller_identity=_identity(),
    )

    assert result.status is AgentResponseStatus.TIMEOUT


def test_safe_remote_tool_execution() -> None:
    manager, _ = _central_manager()

    result = manager.execute(
        _agent_request(),
        caller_identity=_identity(),
    )

    assert result.status is AgentResponseStatus.SUCCESS
    assert result.result is not None
    assert "runtime_status" in result.result


def test_structured_remote_result() -> None:
    *_, endpoint = _runtime()

    result = endpoint.handle(
        _remote_request(
            request_id="structured-result"
        )
    )

    assert result.request_id == "structured-result"
    assert result.agent_id == AGENT_ID
    assert result.tool_id == SYSTEM_INFO
    assert result.status is AgentResponseStatus.SUCCESS


def test_remote_audit_generated() -> None:
    *_, audit, endpoint = _runtime()

    endpoint.handle(
        _remote_request(
            request_id="audit-request"
        )
    )

    event_types = {
        event.event_type
        for event in audit.events
    }

    assert HomeServerAuditEventType.REMOTE_REQUESTED in event_types
    assert HomeServerAuditEventType.REMOTE_STARTED in event_types
    assert HomeServerAuditEventType.REMOTE_SUCCEEDED in event_types


def test_no_secrets_in_remote_audit() -> None:
    (
        _,
        _,
        _,
        _,
        _,
        _,
        audit,
        endpoint,
    ) = _runtime(
        grants=frozenset(
            {
                SYSTEM_INFO,
                BROWSER_OPEN,
            }
        )
    )

    marker = "SECRET-MARKER-DO-NOT-AUDIT"

    endpoint.handle(
        _remote_request(
            request_id="secret-audit",
            tool_id=BROWSER_OPEN,
            capability=BROWSER_OPEN,
            payload=(
                ToolValue(
                    name="url",
                    value=(
                        "https://youtube.com/watch"
                        f"?q={marker}"
                    ),
                ),
            ),
        )
    )

    assert marker not in repr(audit.events)
    assert SERVER_CREDENTIAL not in repr(audit.events)
    assert AGENT_CREDENTIAL not in repr(audit.events)


def test_ai_cannot_bypass_policy() -> None:
    manager, _ = _central_manager(
        policy_rule=PolicyRule(
            action_name=SYSTEM_INFO,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.ADMIN,
            deny_always=True,
        ),
        sandbox=MustNotExecuteSandbox(),
    )

    result = manager.execute(
        _agent_request(),
        caller_identity=_identity(
            permission=PermissionLevel.ADMIN
        ),
    )

    assert result.status is AgentResponseStatus.DENIED


def test_agent_cannot_bypass_central_policy() -> None:
    manager, remote_audit = _central_manager(
        policy_rule=PolicyRule(
            action_name=SYSTEM_INFO,
            category=ActionCategory.READ_ONLY,
            required_permission=PermissionLevel.BASIC,
            deny_always=True,
        ),
        sandbox=MustNotExecuteSandbox(),
    )

    result = manager.execute(
        _agent_request(),
        caller_identity=_identity(),
    )

    assert result.status is AgentResponseStatus.DENIED
    assert not remote_audit.events


def test_apk_cannot_directly_control_agent() -> None:
    *_, endpoint = _runtime()

    request = _remote_request(
        controller_id="apk-client",
    )

    result = endpoint.handle(request)

    assert result.status is AgentResponseStatus.DENIED


def test_transport_rejects_public_listener() -> None:
    try:
        SecureTransportConfiguration(
            mode=SecureTransportMode.LOCAL_LAN,
            public_listener=True,
        )
    except ValueError:
        return

    raise AssertionError(
        "public Agent listener must be rejected"
    )


def test_transport_rejects_unencrypted_mode() -> None:
    try:
        SecureTransportConfiguration(
            mode=SecureTransportMode.LOCAL_LAN,
            encryption_required=False,
        )
    except ValueError:
        return

    raise AssertionError(
        "unencrypted Agent transport must be rejected"
    )


def test_agent_endpoint_has_no_generic_executor() -> None:
    import agents.remote_endpoint as endpoint_module
    import home_server.transport as transport_module

    source = (
        inspect.getsource(endpoint_module)
        + inspect.getsource(transport_module)
    )

    forbidden = (
        "subprocess",
        "shell=True",
        "os.system(",
        "docker.sock",
        "bash -c",
        "sudo ",
    )

    for token in forbidden:
        assert token not in source
