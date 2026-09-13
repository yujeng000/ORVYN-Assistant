"""PHASE 6 secure controller API tests."""

import inspect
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
from controller_api.https import HttpsTransportConfig
from controller_api.policy import (
    API_ALWAYS_DENIED,
    API_INTERNAL_FAILURE,
    API_SENSITIVE_TEST,
    API_STATUS_READ,
    default_api_policy_rules,
)
from controller_api.rate_limit import (
    FixedWindowRateLimiter,
    RateLimitConfig,
)
from controller_api.sessions import SessionManager
from controller_api.testing import (
    FailingTestTool,
    StaticTestAuthenticator,
    StatusTestTool,
)
from controller_api.tools import (
    ApiToolDefinition,
    ApiToolRegistry,
)
from controller_api.websocket import (
    SecureWebSocketChannel,
    WebSocketState,
)
from interfaces.security import PermissionLevel
from policy.engine import RulePolicyEngine
from providers.deepseek import provider as deepseek_provider_module
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker

NOW = datetime(2026, 9, 13, 12, 0, tzinfo=UTC)


def _build(
    *,
    permission: PermissionLevel = PermissionLevel.BASIC,
    proof: str = "fake-test-proof",
    max_requests: int = 20,
    max_request_chars: int = 1024,
):
    clients = ClientRegistry()
    clients.register(
        ClientRecord(
            client_id="APK-TEST-01",
            credential_id="credential-test-01",
            permission_level=permission,
        )
    )

    authenticator = StaticTestAuthenticator(
        expected_proof=proof
    )

    sessions = SessionManager(
        clients=clients,
        authenticator=authenticator,
        lifetime=timedelta(minutes=10),
        clock=lambda: NOW,
        id_factory=lambda: "session-test-01",
    )

    approvals = InMemoryApprovalStore()

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(default_api_policy_rules()),
        StrictPermissionChecker(
            approvals,
            clock=lambda: NOW,
        ),
        InMemoryAuditSink(),
        clock=lambda: NOW,
    )

    tools = ApiToolRegistry()
    tools.register(
        ApiToolDefinition(
            action=API_STATUS_READ,
            handler=StatusTestTool(),
        )
    )
    tools.register(
        ApiToolDefinition(
            action=API_SENSITIVE_TEST,
            handler=StatusTestTool(),
        )
    )
    tools.register(
        ApiToolDefinition(
            action=API_ALWAYS_DENIED,
            handler=StatusTestTool(),
        )
    )
    tools.register(
        ApiToolDefinition(
            action=API_INTERNAL_FAILURE,
            handler=FailingTestTool(),
        )
    )

    audit = InMemoryApiAuditSink()

    gateway = ControllerApiGateway(
        sessions=sessions,
        authorizer=authorizer,
        tools=tools,
        rate_limiter=FixedWindowRateLimiter(
            RateLimitConfig(
                max_requests=max_requests,
                window=timedelta(minutes=1),
            ),
            clock=lambda: NOW,
        ),
        audit=audit,
        max_request_chars=max_request_chars,
        clock=lambda: NOW,
    )

    return clients, sessions, gateway, audit


def _open_session(
    sessions: SessionManager,
    *,
    proof: str = "fake-test-proof",
):
    result = sessions.open(
        client_id="APK-TEST-01",
        credential=ClientCredential(
            credential_id="credential-test-01",
            proof=proof,
        ),
    )
    return result


def _request(
    *,
    session_id: str = "session-test-01",
    client_id: str = "APK-TEST-01",
    action: str = API_STATUS_READ,
    payload: ApiPayload | None = None,
    request_id: str = "request-1",
) -> ApiRequest:
    effective_payload = payload or ApiPayload()

    return ApiRequest(
        protocol_version="1.0",
        request_id=request_id,
        client_id=client_id,
        session_id=session_id,
        timestamp=NOW,
        action=action,
        payload=effective_payload,
    )


def test_valid_authenticated_request() -> None:
    _, sessions, gateway, _ = _build()
    session = _open_session(sessions)

    assert session.authenticated is True

    response = gateway.handle(_request())

    assert response.status is ApiStatus.SUCCESS


def test_invalid_authentication() -> None:
    _, sessions, _, _ = _build()

    result = _open_session(
        sessions,
        proof="invalid-proof",
    )

    assert result.authenticated is False


def test_unknown_client() -> None:
    _, sessions, _, _ = _build()

    result = sessions.open(
        client_id="UNKNOWN",
        credential=ClientCredential(
            credential_id="unknown",
            proof="unknown",
        ),
    )

    assert result.authenticated is False


def test_expired_session() -> None:
    clients = ClientRegistry()
    clients.register(
        ClientRecord(
            client_id="APK-TEST-01",
            credential_id="credential-test-01",
            permission_level=PermissionLevel.BASIC,
        )
    )

    now = [NOW]

    sessions = SessionManager(
        clients=clients,
        authenticator=StaticTestAuthenticator(
            "fake-test-proof"
        ),
        lifetime=timedelta(seconds=1),
        clock=lambda: now[0],
        id_factory=lambda: "session-expiring",
    )

    opened = _open_session(sessions)
    assert opened.authenticated is True

    now[0] = NOW + timedelta(seconds=2)

    assert (
        sessions.validate(
            session_id="session-expiring",
            client_id="APK-TEST-01",
        )
        is None
    )


def test_revoked_session() -> None:
    _, sessions, gateway, _ = _build()
    _open_session(sessions)

    assert sessions.revoke("session-test-01") is True

    response = gateway.handle(_request())

    assert response.error_code is ApiErrorCode.AUTHENTICATION_FAILED


def test_authorization_denied() -> None:
    _, sessions, gateway, _ = _build(
        permission=PermissionLevel.BASIC
    )
    _open_session(sessions)

    response = gateway.handle(
        _request(action=API_SENSITIVE_TEST)
    )

    assert response.status is ApiStatus.DENIED


def test_policy_denied() -> None:
    _, sessions, gateway, _ = _build(
        permission=PermissionLevel.ADMIN
    )
    _open_session(sessions)

    response = gateway.handle(
        _request(action=API_ALWAYS_DENIED)
    )

    assert response.status is ApiStatus.DENIED


def test_malformed_request() -> None:
    _, _, gateway, _ = _build()

    response = gateway.handle(
        {"not": "an ApiRequest"}
    )

    assert response.error_code is ApiErrorCode.INVALID_REQUEST


def test_oversized_request() -> None:
    _, sessions, gateway, _ = _build(
        max_request_chars=80
    )
    _open_session(sessions)

    response = gateway.handle(
        _request(
            payload=ApiPayload(
                (
                    ApiParameter(
                        name="value",
                        value="x" * 500,
                    ),
                )
            )
        )
    )

    assert response.error_code is ApiErrorCode.INVALID_REQUEST


def test_rate_limit() -> None:
    _, sessions, gateway, _ = _build(
        max_requests=1
    )
    _open_session(sessions)

    first = gateway.handle(
        _request(request_id="rate-1")
    )
    second = gateway.handle(
        _request(request_id="rate-2")
    )

    assert first.status is ApiStatus.SUCCESS
    assert second.status is ApiStatus.RATE_LIMITED


def test_websocket_authentication() -> None:
    _, sessions, gateway, audit = _build()
    _open_session(sessions)

    websocket = SecureWebSocketChannel(
        gateway=gateway,
        audit=audit,
        max_message_chars=1024,
    )

    result = websocket.receive(_request())

    assert result.response is not None
    assert result.response.status is ApiStatus.SUCCESS


def test_websocket_invalid_message_closes_connection() -> None:
    _, _, gateway, audit = _build()

    websocket = SecureWebSocketChannel(
        gateway=gateway,
        audit=audit,
        max_message_chars=1024,
    )

    result = websocket.receive("invalid")

    assert result.state is WebSocketState.CLOSED


def test_websocket_unauthorized_action() -> None:
    _, sessions, gateway, audit = _build()
    _open_session(sessions)

    websocket = SecureWebSocketChannel(
        gateway=gateway,
        audit=audit,
        max_message_chars=1024,
    )

    result = websocket.receive(
        _request(action="api.unknown.action")
    )

    assert result.response is not None
    assert result.response.status is ApiStatus.DENIED


def test_safe_error_response() -> None:
    _, sessions, gateway, _ = _build()
    _open_session(sessions)

    response = gateway.handle(
        _request(action=API_INTERNAL_FAILURE)
    )

    assert response.status is ApiStatus.ERROR
    assert response.error_code is ApiErrorCode.INTERNAL_ERROR
    assert response.error_message is not None
    assert "RuntimeError" not in response.error_message
    assert "/home/" not in response.error_message


def test_audit_event_generated() -> None:
    _, sessions, gateway, audit = _build()
    _open_session(sessions)

    gateway.handle(_request())

    assert audit.events


def test_audit_does_not_expose_secrets() -> None:
    _, sessions, gateway, audit = _build()

    secret_marker = "SUPER-SECRET-CREDENTIAL-MARKER"

    sessions.open(
        client_id="APK-TEST-01",
        credential=ClientCredential(
            credential_id="credential-test-01",
            proof=secret_marker,
        ),
    )

    gateway.handle(_request())

    assert secret_marker not in repr(audit.events)


def test_api_cannot_bypass_policy() -> None:
    _, sessions, gateway, _ = _build(
        permission=PermissionLevel.ADMIN
    )
    _open_session(sessions)

    response = gateway.handle(
        _request(action=API_ALWAYS_DENIED)
    )

    assert response.status is ApiStatus.DENIED


def test_api_has_no_arbitrary_os_execution() -> None:
    import controller_api.gateway as gateway_module
    import controller_api.tools as tools_module

    source = (
        inspect.getsource(gateway_module)
        + inspect.getsource(tools_module)
    )

    assert "subprocess" not in source
    assert "os.system" not in source
    assert "docker.sock" not in source
    assert "shell=True" not in source


def test_provider_cannot_bypass_api_security_layer() -> None:
    source = inspect.getsource(deepseek_provider_module)

    assert "controller_api" not in source
    assert "ApiToolRegistry" not in source
    assert "AgentToolManager" not in source


def test_internal_failure_defaults_safely() -> None:
    _, sessions, gateway, _ = _build()
    _open_session(sessions)

    response = gateway.handle(
        _request(action=API_INTERNAL_FAILURE)
    )

    assert response.status is ApiStatus.ERROR
    assert response.error_code is ApiErrorCode.INTERNAL_ERROR


def test_https_transport_is_local_and_tls_required() -> None:
    config = HttpsTransportConfig()

    assert config.bind_host == "127.0.0.1"
    assert config.tls_required is True
