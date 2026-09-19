"""PHASE 12 controlled PC action router tests."""

from datetime import UTC, datetime, timedelta

from home_server.controlled_actions import (
    ControlledActionErrorCode,
    ControlledActionStatus,
    ControlledPcActionRequest,
    ControlledPcActionRouter,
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
from safe_tools.catalog import (
    APP_LAUNCH,
    BROWSER_OPEN_URL,
)
from tool_runtime.contracts import ToolValue

NOW = datetime(
    2026,
    9,
    19,
    12,
    0,
    tzinfo=UTC,
)


class RecordingAgentManager:
    def __init__(
        self,
        *,
        response_status: AgentResponseStatus = (
            AgentResponseStatus.SUCCESS
        ),
    ) -> None:
        self.response_status = response_status
        self.requests: list[AgentRequest] = []

    def execute(
        self,
        request: object,
        *,
        caller_identity: RequestIdentity,
    ) -> AgentResponse:
        assert isinstance(request, AgentRequest)
        assert caller_identity.principal_id == "owner"

        self.requests.append(request)

        return AgentResponse(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            agent_id=request.agent_id,
            status=self.response_status,
            timestamp=NOW,
            result=(
                {
                    "opened": True,
                    "mode": "test",
                }
                if request.action == BROWSER_OPEN_URL
                else {
                    "launched": True,
                    "mode": "test",
                }
            ),
            error=(
                None
                if self.response_status
                is AgentResponseStatus.SUCCESS
                else "test failure"
            ),
        )


def _identity() -> RequestIdentity:
    return RequestIdentity(
        principal_id="owner",
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.BASIC,
    )


def _authentication() -> AgentAuthenticationMetadata:
    return AgentAuthenticationMetadata(
        scheme="test",
        credential_id="credential-PC-01",
        assertion_id="opaque-agent-assertion",
    )


def _browser_request(
    *,
    request_id: str = "browser-1",
    controller_id: str = "orvyn-home",
    agent_id: str = "PC-01",
    capability: str = BROWSER_OPEN_URL,
    target: str = "https://youtube.com/",
    created_at: datetime = NOW - timedelta(seconds=1),
    expires_at: datetime = NOW + timedelta(seconds=30),
) -> ControlledPcActionRequest:
    return ControlledPcActionRequest(
        protocol_version="1.0",
        request_id=request_id,
        controller_id=controller_id,
        agent_id=agent_id,
        tool_id=BROWSER_OPEN_URL,
        capability=capability,
        target=target,
        payload=(
            ToolValue(
                name="url",
                value="https://youtube.com/",
            ),
        ),
        created_at=created_at,
        expires_at=expires_at,
        agent_authentication=_authentication(),
    )


def _application_request() -> ControlledPcActionRequest:
    return ControlledPcActionRequest(
        protocol_version="1.0",
        request_id="app-1",
        controller_id="orvyn-home",
        agent_id="PC-01",
        tool_id=APP_LAUNCH,
        capability=APP_LAUNCH,
        target="browser",
        payload=(
            ToolValue(
                name="application_id",
                value="browser",
            ),
        ),
        created_at=NOW - timedelta(seconds=1),
        expires_at=NOW + timedelta(seconds=30),
        agent_authentication=_authentication(),
    )


def _router(
    manager: RecordingAgentManager,
) -> ControlledPcActionRouter:
    return ControlledPcActionRouter(
        controller_id="orvyn-home",
        manager=manager,  # type: ignore[arg-type]
        clock=lambda: NOW,
    )


def test_browser_action_preserves_security_binding() -> None:
    manager = RecordingAgentManager()
    router = _router(manager)

    request = _browser_request()

    result = router.execute(
        request,
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.COMPLETED
    assert result.error_code is None
    assert len(manager.requests) == 1

    forwarded = manager.requests[0]

    assert forwarded.request_id == request.request_id
    assert forwarded.agent_id == "PC-01"
    assert forwarded.action == BROWSER_OPEN_URL
    assert forwarded.requested_capability == BROWSER_OPEN_URL
    assert forwarded.timestamp == request.created_at
    assert forwarded.expires_at == request.expires_at
    assert forwarded.target == request.target
    assert forwarded.parameters == {
        "url": "https://youtube.com/"
    }


def test_application_action_routes_without_arbitrary_command() -> None:
    manager = RecordingAgentManager()
    router = _router(manager)

    result = router.execute(
        _application_request(),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.COMPLETED
    assert len(manager.requests) == 1

    forwarded = manager.requests[0]

    assert forwarded.action == APP_LAUNCH
    assert forwarded.requested_capability == APP_LAUNCH
    assert forwarded.parameters == {
        "application_id": "browser"
    }
    assert forwarded.target == "browser"


def test_expired_request_is_denied_before_agent_manager() -> None:
    manager = RecordingAgentManager()
    router = _router(manager)

    request = _browser_request(
        created_at=NOW - timedelta(seconds=30),
        expires_at=NOW - timedelta(seconds=1),
    )

    result = router.execute(
        request,
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.EXPIRED
    assert result.error_code is ControlledActionErrorCode.EXPIRED
    assert manager.requests == []


def test_controller_identity_mismatch_is_rejected() -> None:
    manager = RecordingAgentManager()
    router = _router(manager)

    result = router.execute(
        _browser_request(
            controller_id="untrusted-controller",
        ),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.REJECTED
    assert result.error_code is ControlledActionErrorCode.REJECTED
    assert manager.requests == []


def test_capability_mismatch_is_rejected() -> None:
    manager = RecordingAgentManager()
    router = _router(manager)

    result = router.execute(
        _browser_request(
            capability=APP_LAUNCH,
        ),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.REJECTED
    assert manager.requests == []


def test_target_payload_mismatch_is_rejected() -> None:
    manager = RecordingAgentManager()
    router = _router(manager)

    result = router.execute(
        _browser_request(
            target="https://google.com/",
        ),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.REJECTED
    assert manager.requests == []


def test_agent_denial_maps_to_controlled_rejection() -> None:
    manager = RecordingAgentManager(
        response_status=AgentResponseStatus.DENIED,
    )
    router = _router(manager)

    result = router.execute(
        _browser_request(),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.REJECTED
    assert result.error_code is ControlledActionErrorCode.REJECTED


def test_agent_timeout_maps_to_failed_timeout() -> None:
    manager = RecordingAgentManager(
        response_status=AgentResponseStatus.TIMEOUT,
    )
    router = _router(manager)

    result = router.execute(
        _browser_request(),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.FAILED
    assert result.error_code is ControlledActionErrorCode.TIMEOUT


def test_agent_disconnect_maps_to_failed_disconnect() -> None:
    manager = RecordingAgentManager(
        response_status=AgentResponseStatus.DISCONNECTED,
    )
    router = _router(manager)

    result = router.execute(
        _browser_request(),
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.FAILED
    assert (
        result.error_code
        is ControlledActionErrorCode.DISCONNECTED
    )


def test_future_timestamp_is_rejected() -> None:
    manager = RecordingAgentManager()
    router = _router(manager)

    request = _browser_request(
        created_at=NOW + timedelta(seconds=1),
        expires_at=NOW + timedelta(seconds=30),
    )

    result = router.execute(
        request,
        caller_identity=_identity(),
    )

    assert result.status is ControlledActionStatus.REJECTED
    assert (
        result.error_code
        is ControlledActionErrorCode.INVALID_REQUEST
    )
    assert manager.requests == []
