"""PHASE 11 controller API to privilege broker adapter tests."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from controller_api.contracts import ApiParameter, ApiPayload
from controller_api.policy import (
    API_PRIVILEGE_APPROVE,
    API_PRIVILEGE_DENY,
    API_PRIVILEGE_REVOKE,
    default_api_policy_rules,
)
from controller_api.privilege import (
    PrivilegeApiOperation,
    PrivilegeDecisionApiTool,
    register_privilege_api_tools,
)
from controller_api.tools import (
    ApiToolContext,
    ApiToolRegistry,
)
from interfaces.security import (
    ActionCategory,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from security.privilege.contracts import (
    ApprovalCommand,
    ApprovalDecision,
    PrivilegeResult,
    PrivilegeStatus,
)

NOW = datetime(2026, 9, 18, 18, 0, tzinfo=UTC)
EXPIRES = NOW + timedelta(minutes=5)

FINGERPRINT = (
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)


@dataclass(frozen=True, slots=True)
class FakeRequestView:
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class FakeStateView:
    request: FakeRequestView
    request_fingerprint: str


class FakeStateLookup:
    def __init__(
        self,
        record: FakeStateView | None,
    ) -> None:
        self._record = record

    def get(
        self,
        request_id: str,
    ) -> FakeStateView | None:
        if request_id != "privilege-1":
            return None

        return self._record


class FakeBroker:
    def __init__(self) -> None:
        self.approval_calls = 0
        self.revoke_calls = 0

        self.command: ApprovalCommand | None = None
        self.approver: RequestIdentity | None = None
        self.revoke_actor: RequestIdentity | None = None

    def apply_approval(
        self,
        *,
        request_id: str,
        command: ApprovalCommand,
        approver: RequestIdentity,
    ) -> PrivilegeResult:
        self.approval_calls += 1
        self.command = command
        self.approver = approver

        status = (
            PrivilegeStatus.APPROVED
            if command.decision is ApprovalDecision.ALLOW_ONCE
            else PrivilegeStatus.DENIED
        )

        return PrivilegeResult(
            request_id=request_id,
            status=status,
            timestamp=NOW,
        )

    def revoke(
        self,
        *,
        request_id: str,
        actor: RequestIdentity,
    ) -> PrivilegeResult:
        self.revoke_calls += 1
        self.revoke_actor = actor

        return PrivilegeResult(
            request_id=request_id,
            status=PrivilegeStatus.REVOKED,
            timestamp=NOW,
        )


def _identity() -> RequestIdentity:
    return RequestIdentity(
        principal_id="APK-ADMIN-01",
        identity_type=IdentityType.SERVICE,
        permission_level=PermissionLevel.ADMIN,
    )


def _context() -> ApiToolContext:
    return ApiToolContext(
        request_id="api-request-1",
        client_id="APK-ADMIN-01",
        session_id="session-1",
        identity=_identity(),
    )


def _states(
    *,
    fingerprint: str = FINGERPRINT,
    expires_at: datetime = EXPIRES,
) -> FakeStateLookup:
    return FakeStateLookup(
        FakeStateView(
            request=FakeRequestView(
                expires_at=expires_at,
            ),
            request_fingerprint=fingerprint,
        )
    )


def _payload(
    *,
    decision: str,
    fingerprint: str = FINGERPRINT,
    extras: tuple[ApiParameter, ...] = (),
) -> ApiPayload:
    return ApiPayload(
        (
            ApiParameter(
                name="request_id",
                value="privilege-1",
            ),
            ApiParameter(
                name="request_fingerprint",
                value=fingerprint,
            ),
            ApiParameter(
                name="decision",
                value=decision,
            ),
            *extras,
        )
    )


def _result_map(
    result: tuple[ApiParameter, ...],
) -> dict[str, object]:
    return {
        parameter.name: parameter.value
        for parameter in result
    }


def test_allow_once_uses_authenticated_approver() -> None:
    broker = FakeBroker()

    tool = PrivilegeDecisionApiTool(
        operation=PrivilegeApiOperation.APPROVE,
        broker=broker,
        states=_states(),
        clock=lambda: NOW,
    )

    result = tool.execute(
        _payload(decision="allow_once"),
        context=_context(),
    )

    values = _result_map(result)

    assert values["processed"] is True
    assert values["status"] == "approved"

    assert broker.approval_calls == 1
    assert broker.command is not None
    assert broker.approver is not None

    assert (
        broker.command.approver_id
        == "APK-ADMIN-01"
    )
    assert (
        broker.approver.principal_id
        == "APK-ADMIN-01"
    )


def test_allow_once_expiration_comes_from_server_state() -> None:
    broker = FakeBroker()

    tool = PrivilegeDecisionApiTool(
        operation=PrivilegeApiOperation.APPROVE,
        broker=broker,
        states=_states(),
        clock=lambda: NOW,
    )

    tool.execute(
        _payload(decision="allow_once"),
        context=_context(),
    )

    assert broker.command is not None
    assert broker.command.expires_at == EXPIRES


def test_deny_maps_to_phase10_deny_decision() -> None:
    broker = FakeBroker()

    tool = PrivilegeDecisionApiTool(
        operation=PrivilegeApiOperation.DENY,
        broker=broker,
        states=_states(),
        clock=lambda: NOW,
    )

    result = tool.execute(
        _payload(decision="deny"),
        context=_context(),
    )

    values = _result_map(result)

    assert values["processed"] is True
    assert values["status"] == "denied"

    assert broker.command is not None
    assert (
        broker.command.decision
        is ApprovalDecision.DENY
    )
    assert broker.command.expires_at is None


def test_payload_cannot_supply_approver_identity() -> None:
    broker = FakeBroker()

    tool = PrivilegeDecisionApiTool(
        operation=PrivilegeApiOperation.APPROVE,
        broker=broker,
        states=_states(),
        clock=lambda: NOW,
    )

    result = tool.execute(
        _payload(
            decision="allow_once",
            extras=(
                ApiParameter(
                    name="approver_id",
                    value="SPOOFED",
                ),
            ),
        ),
        context=_context(),
    )

    values = _result_map(result)

    assert values["processed"] is False
    assert values["status"] == "denied"
    assert broker.approval_calls == 0


def test_fingerprint_mismatch_blocks_broker() -> None:
    broker = FakeBroker()

    tool = PrivilegeDecisionApiTool(
        operation=PrivilegeApiOperation.APPROVE,
        broker=broker,
        states=_states(
            fingerprint="b" * 64,
        ),
        clock=lambda: NOW,
    )

    result = tool.execute(
        _payload(decision="allow_once"),
        context=_context(),
    )

    values = _result_map(result)

    assert values["processed"] is False
    assert values["status"] == "denied"
    assert broker.approval_calls == 0


def test_api_action_and_decision_must_match() -> None:
    broker = FakeBroker()

    tool = PrivilegeDecisionApiTool(
        operation=PrivilegeApiOperation.APPROVE,
        broker=broker,
        states=_states(),
        clock=lambda: NOW,
    )

    result = tool.execute(
        _payload(decision="deny"),
        context=_context(),
    )

    assert _result_map(result)["processed"] is False
    assert broker.approval_calls == 0


def test_revoke_also_requires_matching_fingerprint() -> None:
    broker = FakeBroker()

    tool = PrivilegeDecisionApiTool(
        operation=PrivilegeApiOperation.REVOKE,
        broker=broker,
        states=_states(
            fingerprint="b" * 64,
        ),
        clock=lambda: NOW,
    )

    result = tool.execute(
        _payload(decision="revoke"),
        context=_context(),
    )

    assert _result_map(result)["processed"] is False
    assert broker.revoke_calls == 0


def test_valid_revoke_uses_authenticated_actor() -> None:
    broker = FakeBroker()

    tool = PrivilegeDecisionApiTool(
        operation=PrivilegeApiOperation.REVOKE,
        broker=broker,
        states=_states(),
        clock=lambda: NOW,
    )

    result = tool.execute(
        _payload(decision="revoke"),
        context=_context(),
    )

    values = _result_map(result)

    assert values["processed"] is True
    assert values["status"] == "revoked"

    assert broker.revoke_calls == 1
    assert broker.revoke_actor is not None
    assert (
        broker.revoke_actor.principal_id
        == "APK-ADMIN-01"
    )


def test_expired_request_is_not_sent_to_broker() -> None:
    broker = FakeBroker()

    tool = PrivilegeDecisionApiTool(
        operation=PrivilegeApiOperation.APPROVE,
        broker=broker,
        states=_states(
            expires_at=NOW,
        ),
        clock=lambda: NOW,
    )

    result = tool.execute(
        _payload(decision="allow_once"),
        context=_context(),
    )

    values = _result_map(result)

    assert values["processed"] is False
    assert values["status"] == "expired"
    assert broker.approval_calls == 0


def test_privilege_api_policy_requires_admin() -> None:
    rules = default_api_policy_rules()

    for action in (
        API_PRIVILEGE_APPROVE,
        API_PRIVILEGE_DENY,
        API_PRIVILEGE_REVOKE,
    ):
        rule = rules[action]

        assert (
            rule.category
            is ActionCategory.PERMISSION_MANAGEMENT
        )
        assert (
            rule.required_permission
            is PermissionLevel.ADMIN
        )
        assert rule.requires_approval is False


def test_registry_adds_all_privilege_api_actions() -> None:
    broker = FakeBroker()
    registry = ApiToolRegistry()

    register_privilege_api_tools(
        registry,
        broker=broker,
        states=_states(),
        clock=lambda: NOW,
    )

    assert registry.get(API_PRIVILEGE_APPROVE) is not None
    assert registry.get(API_PRIVILEGE_DENY) is not None
    assert registry.get(API_PRIVILEGE_REVOKE) is not None
