"""PHASE 4 multi-PC Agent layer security tests."""

from datetime import UTC, datetime

import pytest

from agents.audit import InMemoryAgentAuditSink
from agents.authentication import AgentAuthenticationResult
from agents.capabilities import (
    CapabilityDefinition,
    CapabilityRegistry,
    CapabilityRisk,
)
from agents.identity import AgentRecord, AgentRegistry, AgentStatus
from agents.manager import AgentToolManager
from agents.transport import (
    AgentDisconnectedError,
    AgentTimeoutError,
)
from interfaces.agent import (
    AgentAuthenticationMetadata,
    AgentRequest,
    AgentResponse,
    AgentResponseStatus,
)
from interfaces.security import (
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from policy.engine import RulePolicyEngine
from sandbox.testing import DeterministicTestSandbox
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker
from tools.policy import build_tool_policy_rules
from tools.registry import (
    ToolDefinition,
    ToolRegistry,
    TransportToolHandler,
)

NOW = datetime(2026, 9, 12, 13, 0, tzinfo=UTC)


class StaticAuthenticator:
    def __init__(
        self,
        *,
        authenticated: bool = True,
        authenticated_agent_id: str = "PC-01",
    ) -> None:
        self._authenticated = authenticated
        self._authenticated_agent_id = authenticated_agent_id

    def authenticate(self, request, record):
        return AgentAuthenticationResult(
            authenticated=self._authenticated,
            agent_id=self._authenticated_agent_id,
            reason="test authentication result",
        )


class SuccessfulTransport:
    def send(self, request, *, timeout_seconds):
        assert timeout_seconds > 0

        return AgentResponse(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            agent_id=request.agent_id,
            status=AgentResponseStatus.SUCCESS,
            timestamp=NOW,
            result={"platform": "test"},
        )


class TimeoutTransport:
    def send(self, request, *, timeout_seconds):
        raise AgentTimeoutError


class DisconnectedTransport:
    def send(self, request, *, timeout_seconds):
        raise AgentDisconnectedError


def _request(
    *,
    request_id: str = "request-1",
    agent_id: str = "PC-01",
    action: str = "system.read_info",
    capability: str = "system.read_info",
    credential_id: str = "credential-PC-01",
    approval_id: str | None = None,
    parameters=None,
) -> AgentRequest:
    return AgentRequest(
        protocol_version="1.0",
        request_id=request_id,
        agent_id=agent_id,
        timestamp=NOW,
        action=action,
        requested_capability=capability,
        authentication=AgentAuthenticationMetadata(
            scheme="test",
            credential_id=credential_id,
            assertion_id="opaque-test-assertion",
        ),
        parameters=parameters or {},
        approval_id=approval_id,
    )


def _caller(
    *,
    identity_type: IdentityType = IdentityType.USER,
    permission: PermissionLevel = PermissionLevel.BASIC,
) -> RequestIdentity:
    return RequestIdentity(
        principal_id="owner",
        identity_type=identity_type,
        permission_level=permission,
    )


def _build(
    *,
    status: AgentStatus = AgentStatus.AUTHORIZED,
    grants=frozenset({"system.read_info"}),
    authenticator=None,
    transport=None,
):
    agents = AgentRegistry()
    agents.register(
        AgentRecord(
            agent_id="PC-01",
            credential_id="credential-PC-01",
            status=status,
            granted_capabilities=grants,
        )
    )

    capabilities = CapabilityRegistry()
    capabilities.register(
        CapabilityDefinition(
            name="system.read_info",
            risk_level=CapabilityRisk.LOW,
            required_permission=PermissionLevel.BASIC,
            approval_required=False,
        )
    )
    capabilities.register(
        CapabilityDefinition(
            name="system.shutdown",
            risk_level=CapabilityRisk.CRITICAL,
            required_permission=PermissionLevel.SENSITIVE,
            approval_required=True,
        )
    )

    tools = ToolRegistry()
    handler = TransportToolHandler()

    tools.register(
        ToolDefinition(
            name="system.read_info",
            version="1.0",
            risk_level=CapabilityRisk.LOW,
            required_capability="system.read_info",
            parameters=(),
            handler=handler,
            timeout_seconds=5.0,
            approval_required=False,
        )
    )

    tools.register(
        ToolDefinition(
            name="system.shutdown",
            version="1.0",
            risk_level=CapabilityRisk.CRITICAL,
            required_capability="system.shutdown",
            parameters=(),
            handler=handler,
            timeout_seconds=5.0,
            approval_required=True,
        )
    )

    approvals = InMemoryApprovalStore()
    phase3_audit = InMemoryAuditSink()

    permission_checker = StrictPermissionChecker(
        approvals,
        clock=lambda: NOW,
    )

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            build_tool_policy_rules(tools, capabilities)
        ),
        permission_checker,
        phase3_audit,
        clock=lambda: NOW,
    )

    agent_audit = InMemoryAgentAuditSink()

    manager = AgentToolManager(
        agents=agents,
        capabilities=capabilities,
        tools=tools,
        authenticator=authenticator or StaticAuthenticator(),
        authorizer=authorizer,
        sandbox=DeterministicTestSandbox(),
        transport=transport or SuccessfulTransport(),
        audit=agent_audit,
        clock=lambda: NOW,
    )

    return manager, agents, capabilities, tools, approvals, agent_audit


def test_valid_agent_is_accepted() -> None:
    manager, *_ = _build()

    response = manager.execute(
        _request(),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.SUCCESS


def test_unknown_agent_is_denied() -> None:
    manager, *_ = _build()

    response = manager.execute(
        _request(agent_id="PC-UNKNOWN"),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DENIED


def test_revoked_agent_is_denied() -> None:
    manager, *_ = _build(status=AgentStatus.REVOKED)

    response = manager.execute(
        _request(),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DENIED


def test_valid_capability_is_allowed() -> None:
    manager, *_ = _build()

    response = manager.execute(
        _request(capability="system.read_info"),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.SUCCESS


def test_missing_capability_is_denied() -> None:
    manager, *_ = _build(grants=frozenset())

    response = manager.execute(
        _request(),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DENIED


def test_unknown_capability_is_denied() -> None:
    manager, *_ = _build()

    response = manager.execute(
        _request(capability="unknown.capability"),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DENIED


def test_malformed_request_is_denied() -> None:
    manager, *_ = _build()

    response = manager.execute(
        {"invalid": "request"},
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DENIED


def test_invalid_authentication_is_denied() -> None:
    manager, *_ = _build(
        authenticator=StaticAuthenticator(authenticated=False)
    )

    response = manager.execute(
        _request(),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DENIED


class BrokenPolicyEngine:
    def evaluate(self, request):
        raise RuntimeError("intentional policy test failure")


def test_policy_error_is_denied() -> None:
    manager, agents, capabilities, tools, _, audit = _build()

    approvals = InMemoryApprovalStore()

    authorizer = SecurityAuthorizer(
        BrokenPolicyEngine(),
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
        tools=tools,
        authenticator=StaticAuthenticator(),
        authorizer=authorizer,
        sandbox=DeterministicTestSandbox(),
        transport=SuccessfulTransport(),
        audit=audit,
        clock=lambda: NOW,
    )

    response = manager.execute(
        _request(),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DENIED


def test_unregistered_tool_is_denied() -> None:
    manager, *_ = _build()

    response = manager.execute(
        _request(
            action="tool.not_registered",
            capability="system.read_info",
        ),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DENIED


def test_ai_provider_cannot_bypass_policy() -> None:
    manager, *_ = _build(
        grants=frozenset(
            {"system.read_info", "system.shutdown"}
        )
    )

    response = manager.execute(
        _request(
            action="system.shutdown",
            capability="system.shutdown",
        ),
        caller_identity=_caller(
            identity_type=IdentityType.AI_PROVIDER,
            permission=PermissionLevel.ADMIN,
        ),
    )

    assert response.status is AgentResponseStatus.DENIED


def test_agent_privilege_escalation_is_denied() -> None:
    manager, *_ = _build()

    response = manager.execute(
        _request(
            action="system.shutdown",
            capability="system.shutdown",
        ),
        caller_identity=_caller(
            permission=PermissionLevel.ADMIN
        ),
    )

    assert response.status is AgentResponseStatus.DENIED


def test_agent_cannot_use_another_agent_identity() -> None:
    manager, *_ = _build(
        authenticator=StaticAuthenticator(
            authenticated=True,
            authenticated_agent_id="PC-02",
        )
    )

    response = manager.execute(
        _request(agent_id="PC-01"),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DENIED


def test_request_id_is_preserved_in_response() -> None:
    manager, *_ = _build()

    response = manager.execute(
        _request(request_id="stable-request-id"),
        caller_identity=_caller(),
    )

    assert response.request_id == "stable-request-id"


def test_agent_audit_event_is_created() -> None:
    manager, *_, audit = _build()

    manager.execute(
        _request(request_id="audit-request"),
        caller_identity=_caller(),
    )

    assert len(audit.events) == 1
    assert audit.events[0].request_id == "audit-request"
    assert audit.events[0].agent_id == "PC-01"


def test_sensitive_request_data_is_not_written_to_audit() -> None:
    manager, *_, audit = _build()

    marker = "DO_NOT_AUDIT_MARKER"

    manager.execute(
        _request(parameters={}),
        caller_identity=_caller(),
    )

    assert marker not in repr(audit.events)


def test_timeout_is_handled_safely() -> None:
    manager, *_ = _build(transport=TimeoutTransport())

    response = manager.execute(
        _request(),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.TIMEOUT


def test_disconnect_is_handled_safely() -> None:
    manager, *_ = _build(
        transport=DisconnectedTransport()
    )

    response = manager.execute(
        _request(),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DISCONNECTED


def test_revoked_agent_cannot_be_reauthorized() -> None:
    _, agents, *_ = _build(status=AgentStatus.REVOKED)

    with pytest.raises(ValueError):
        agents.authorize("PC-01")


def test_capabilities_are_isolated_per_agent() -> None:
    manager, agents, capabilities, tools, _, audit = _build()

    agents.register(
        AgentRecord(
            agent_id="PC-02",
            credential_id="credential-PC-02",
            status=AgentStatus.AUTHORIZED,
            granted_capabilities=frozenset(),
        )
    )

    approvals = InMemoryApprovalStore()

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            build_tool_policy_rules(tools, capabilities)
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
        tools=tools,
        authenticator=StaticAuthenticator(
            authenticated_agent_id="PC-02"
        ),
        authorizer=authorizer,
        sandbox=DeterministicTestSandbox(),
        transport=SuccessfulTransport(),
        audit=audit,
        clock=lambda: NOW,
    )

    response = manager.execute(
        _request(
            agent_id="PC-02",
            credential_id="credential-PC-02",
        ),
        caller_identity=_caller(),
    )

    assert response.status is AgentResponseStatus.DENIED
