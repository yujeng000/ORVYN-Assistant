"""PHASE 11 authenticated API tool context tests."""

from datetime import UTC, datetime, timedelta

from controller_api.audit import InMemoryApiAuditSink
from controller_api.auth import (
    ClientCredential,
    ClientRecord,
    ClientRegistry,
)
from controller_api.contracts import (
    ApiErrorCode,
    ApiParameter,
    ApiPayload,
    ApiRequest,
    ApiStatus,
)
from controller_api.gateway import ControllerApiGateway
from controller_api.rate_limit import (
    FixedWindowRateLimiter,
    RateLimitConfig,
)
from controller_api.sessions import SessionManager
from controller_api.testing import StaticTestAuthenticator
from controller_api.tools import (
    ApiToolContext,
    ApiToolDefinition,
    ApiToolRegistry,
)
from interfaces.security import (
    ActionCategory,
    IdentityType,
    PermissionLevel,
)
from policy.engine import RulePolicyEngine
from policy.rules import PolicyRule
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker

NOW = datetime(2026, 9, 18, 17, 0, tzinfo=UTC)
ACTION = "api.context.test"
CLIENT_ID = "APK-CONTEXT-01"
SESSION_ID = "session-context-01"


class ContextCaptureTool:
    def __init__(self) -> None:
        self.context: ApiToolContext | None = None
        self.calls = 0

    def execute(
        self,
        payload: ApiPayload,
        *,
        context: ApiToolContext,
    ) -> tuple[ApiParameter, ...]:
        self.calls += 1
        self.context = context

        return (
            ApiParameter(
                name="authenticated_client",
                value=context.client_id,
            ),
        )


def _build() -> tuple[
    SessionManager,
    ControllerApiGateway,
    ContextCaptureTool,
]:
    clients = ClientRegistry()
    clients.register(
        ClientRecord(
            client_id=CLIENT_ID,
            credential_id="credential-context-01",
            permission_level=PermissionLevel.BASIC,
        )
    )

    sessions = SessionManager(
        clients=clients,
        authenticator=StaticTestAuthenticator(
            expected_proof="context-test-proof"
        ),
        lifetime=timedelta(minutes=10),
        clock=lambda: NOW,
        id_factory=lambda: SESSION_ID,
    )

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            {
                ACTION: PolicyRule(
                    action_name=ACTION,
                    category=ActionCategory.READ_ONLY,
                    required_permission=PermissionLevel.BASIC,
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

    capture = ContextCaptureTool()

    tools = ApiToolRegistry()
    tools.register(
        ApiToolDefinition(
            action=ACTION,
            contextual_handler=capture,
        )
    )

    gateway = ControllerApiGateway(
        sessions=sessions,
        authorizer=authorizer,
        tools=tools,
        rate_limiter=FixedWindowRateLimiter(
            RateLimitConfig(
                max_requests=20,
                window=timedelta(minutes=1),
            ),
            clock=lambda: NOW,
        ),
        audit=InMemoryApiAuditSink(),
        max_request_chars=2048,
        clock=lambda: NOW,
    )

    return sessions, gateway, capture


def _request(
    *,
    session_id: str = SESSION_ID,
) -> ApiRequest:
    return ApiRequest(
        protocol_version="1.0",
        request_id="request-context-01",
        client_id=CLIENT_ID,
        session_id=session_id,
        timestamp=NOW,
        action=ACTION,
        payload=ApiPayload(
            (
                ApiParameter(
                    name="client_id",
                    value="SPOOFED-CLIENT",
                ),
            )
        ),
    )


def test_context_comes_from_authenticated_session() -> None:
    sessions, gateway, capture = _build()

    opened = sessions.open(
        client_id=CLIENT_ID,
        credential=ClientCredential(
            credential_id="credential-context-01",
            proof="context-test-proof",
        ),
    )

    assert opened.authenticated is True

    response = gateway.handle(_request())

    assert response.status is ApiStatus.SUCCESS
    assert capture.context is not None
    assert capture.context.client_id == CLIENT_ID
    assert capture.context.identity.principal_id == CLIENT_ID
    assert (
        capture.context.identity.identity_type
        is IdentityType.SERVICE
    )


def test_payload_cannot_spoof_authenticated_client() -> None:
    sessions, gateway, capture = _build()

    sessions.open(
        client_id=CLIENT_ID,
        credential=ClientCredential(
            credential_id="credential-context-01",
            proof="context-test-proof",
        ),
    )

    gateway.handle(_request())

    assert capture.context is not None
    assert capture.context.client_id != "SPOOFED-CLIENT"


def test_contextual_handler_not_called_without_session() -> None:
    _, gateway, capture = _build()

    response = gateway.handle(
        _request(session_id="invalid-session")
    )

    assert response.status is ApiStatus.DENIED
    assert (
        response.error_code
        is ApiErrorCode.AUTHENTICATION_FAILED
    )
    assert capture.calls == 0


def test_legacy_handler_contract_remains_supported() -> None:
    class LegacyTool:
        def execute(
            self,
            payload: ApiPayload,
        ) -> tuple[ApiParameter, ...]:
            return (
                ApiParameter(
                    name="legacy",
                    value=True,
                ),
            )

    tool = ApiToolDefinition(
        action="api.legacy.test",
        handler=LegacyTool(),
    )

    result = tool.execute(
        ApiPayload(),
        context=ApiToolContext(
            request_id="request-legacy",
            client_id="client-legacy",
            session_id="session-legacy",
            identity=__import__(
                "interfaces.security",
                fromlist=["RequestIdentity"],
            ).RequestIdentity(
                principal_id="client-legacy",
                identity_type=IdentityType.SERVICE,
                permission_level=PermissionLevel.BASIC,
            ),
        ),
    )

    assert result[0].value is True


def test_tool_definition_rejects_multiple_handlers() -> None:
    class LegacyTool:
        def execute(
            self,
            payload: ApiPayload,
        ) -> tuple[ApiParameter, ...]:
            return ()

    class ContextTool:
        def execute(
            self,
            payload: ApiPayload,
            *,
            context: ApiToolContext,
        ) -> tuple[ApiParameter, ...]:
            return ()

    try:
        ApiToolDefinition(
            action="api.invalid",
            handler=LegacyTool(),
            contextual_handler=ContextTool(),
        )
    except ValueError:
        return

    raise AssertionError(
        "multiple API tool handlers must be rejected"
    )
