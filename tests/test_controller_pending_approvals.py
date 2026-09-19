"""PHASE 11 pending approval inbox API tests."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from controller_api.contracts import ApiParameter, ApiPayload
from controller_api.pending_approvals import (
    PendingApprovalApiTool,
    register_pending_approval_api_tool,
)
from controller_api.policy import (
    API_PRIVILEGE_PENDING_READ,
    default_api_policy_rules,
)
from controller_api.tools import ApiToolContext, ApiToolRegistry
from interfaces.security import (
    ActionCategory,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from security.privilege.contracts import (
    PrivilegeStatus,
    privilege_request_fingerprint,
)
from security.privilege.notifier import InMemoryApprovalInbox

NOW = datetime(2026, 9, 19, 0, 0, tzinfo=UTC)


class FakeRisk(StrEnum):
    HIGH = "high"


class FakePrivilege(StrEnum):
    ADMIN = "admin"


@dataclass(frozen=True, slots=True)
class FakeScope:
    name: str
    value: str


@dataclass(frozen=True, slots=True)
class FakeRequest:
    protocol_version: str = "1.0"
    request_id: str = "privilege-1"
    agent_id: str = "PC-01"
    controller_id: str = "ORVYN-SERVER"
    tool_id: str = "system.controlled.test"
    requested_capability: str = "system.controlled.capability"
    risk_level: FakeRisk = FakeRisk.HIGH
    privilege_level: FakePrivilege = FakePrivilege.ADMIN
    reason: str = "Explicit approval required."
    target: str = "PC-01"
    action_description: str = "Perform controlled action."
    scope: tuple[FakeScope, ...] = (
        FakeScope(
            name="resource",
            value="test-resource",
        ),
    )
    created_at: datetime = NOW
    expires_at: datetime = NOW + timedelta(minutes=5)
    approval_required: bool = True


@dataclass(frozen=True, slots=True)
class FakeState:
    request_fingerprint: str
    status: PrivilegeStatus


class FakeStates:
    def __init__(
        self,
        records: dict[str, FakeState],
    ) -> None:
        self._records = records

    def get(
        self,
        request_id: str,
    ) -> FakeState | None:
        return self._records.get(request_id)


def _identity(
    principal_id: str = "APK-ADMIN-01",
) -> RequestIdentity:
    return RequestIdentity(
        principal_id=principal_id,
        identity_type=IdentityType.SERVICE,
        permission_level=PermissionLevel.ADMIN,
    )


def _context(
    *,
    client_id: str = "APK-ADMIN-01",
    principal_id: str = "APK-ADMIN-01",
) -> ApiToolContext:
    return ApiToolContext(
        request_id="api-request-1",
        client_id=client_id,
        session_id="session-1",
        identity=_identity(principal_id),
    )


def _values(
    parameters: tuple[ApiParameter, ...],
) -> dict[str, object]:
    return {
        parameter.name: parameter.value
        for parameter in parameters
    }


def _setup(
    *,
    status: PrivilegeStatus = PrivilegeStatus.PENDING,
    request: FakeRequest | None = None,
    fingerprint_override: str | None = None,
):
    item = request or FakeRequest()
    fingerprint = privilege_request_fingerprint(item)  # type: ignore[arg-type]

    inbox = InMemoryApprovalInbox()
    inbox.notify_pending(item)  # type: ignore[arg-type]

    states = FakeStates(
        {
            item.request_id: FakeState(
                request_fingerprint=(
                    fingerprint_override or fingerprint
                ),
                status=status,
            )
        }
    )

    tool = PendingApprovalApiTool(
        inbox=inbox,
        states=states,
        clock=lambda: NOW,
    )

    return inbox, states, tool


def test_pending_request_exposes_security_metadata() -> None:
    _, _, tool = _setup()

    result = _values(
        tool.execute(
            ApiPayload(),
            context=_context(),
        )
    )

    assert result["pending"] is True
    assert result["pending_count"] == 1
    assert result["request_id"] == "privilege-1"
    assert result["tool_id"] == "system.controlled.test"
    assert (
        result["capability"]
        == "system.controlled.capability"
    )
    assert result["risk_level"] == "high"
    assert result["privilege_level"] == "admin"
    assert result["target"] == "PC-01"
    assert result["status"] == "pending"
    assert result["scope_count"] == 1
    assert result["scope_0_name"] == "resource"
    assert result["scope_0_value"] == "test-resource"


def test_non_pending_state_is_not_exposed() -> None:
    _, _, tool = _setup(
        status=PrivilegeStatus.APPROVED,
    )

    result = _values(
        tool.execute(
            ApiPayload(),
            context=_context(),
        )
    )

    assert result["pending"] is False
    assert result["pending_count"] == 0


def test_expired_request_is_not_exposed() -> None:
    request = FakeRequest(
        created_at=NOW - timedelta(minutes=2),
        expires_at=NOW - timedelta(minutes=1),
    )

    _, _, tool = _setup(request=request)

    result = _values(
        tool.execute(
            ApiPayload(),
            context=_context(),
        )
    )

    assert result["pending"] is False


def test_query_rejects_parameters() -> None:
    _, _, tool = _setup()

    result = _values(
        tool.execute(
            ApiPayload(
                (
                    ApiParameter(
                        name="request_id",
                        value="spoofed",
                    ),
                )
            ),
            context=_context(),
        )
    )

    assert result["pending"] is False
    assert "error" in result


def test_authenticated_identity_mismatch_fails_closed() -> None:
    _, _, tool = _setup()

    result = _values(
        tool.execute(
            ApiPayload(),
            context=_context(
                principal_id="DIFFERENT-IDENTITY",
            ),
        )
    )

    assert result["pending"] is False
    assert "error" in result


def test_fingerprint_integrity_failure_fails_closed() -> None:
    _, _, tool = _setup(
        fingerprint_override="b" * 64,
    )

    result = _values(
        tool.execute(
            ApiPayload(),
            context=_context(),
        )
    )

    assert result["pending"] is False
    assert "error" in result


def test_inbox_same_request_notification_is_idempotent() -> None:
    request = FakeRequest()
    inbox = InMemoryApprovalInbox()

    inbox.notify_pending(request)  # type: ignore[arg-type]
    inbox.notify_pending(request)  # type: ignore[arg-type]

    assert len(inbox.pending_requests()) == 1


def test_pending_read_policy_is_admin_read_only() -> None:
    rule = default_api_policy_rules()[
        API_PRIVILEGE_PENDING_READ
    ]

    assert rule.category is ActionCategory.READ_ONLY
    assert rule.required_permission is PermissionLevel.ADMIN
    assert rule.requires_approval is False


def test_pending_api_tool_registration() -> None:
    inbox, states, _ = _setup()
    registry = ApiToolRegistry()

    register_pending_approval_api_tool(
        registry,
        inbox=inbox,
        states=states,
        clock=lambda: NOW,
    )

    assert (
        registry.get(API_PRIVILEGE_PENDING_READ)
        is not None
    )
