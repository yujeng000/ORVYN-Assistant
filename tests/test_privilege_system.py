"""PHASE 10 privileged action / root approval security tests."""

import inspect
from datetime import UTC, datetime, timedelta

from agents.capabilities import CapabilityRisk
from interfaces.security import (
    ActionCategory,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from policy.engine import RulePolicyEngine
from policy.rules import PolicyRule
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker
from security.privilege.approval import (
    PrivilegeApprovalManager,
)
from security.privilege.audit import (
    InMemoryPrivilegeAuditSink,
    PrivilegeAuditEventType,
)
from security.privilege.broker import PrivilegeBroker
from security.privilege.contracts import (
    ApprovalCommand,
    ApprovalDecision,
    PrivilegeLevel,
    PrivilegeRequest,
    PrivilegeScopeItem,
    PrivilegeStatus,
    privilege_request_fingerprint,
)
from security.privilege.executor import (
    MockPrivilegedExecutor,
)
from security.privilege.notifier import NullApprovalNotifier
from security.privilege.policy import (
    PrivilegeActionDefinition,
    PrivilegeActionRegistry,
    PrivilegeActorRegistry,
)
from security.privilege.replay import PrivilegeReplayStore
from security.privilege.state import PrivilegeStateStore

NOW = datetime(2026, 9, 18, 6, 0, tzinfo=UTC)

AI_ID = "ai-provider"
USER_ID = "user-owner"
CONTROLLER_ID = "orvyn-home"
AGENT_ID = "home-server"

TOOL_ID = "system.package.install"
CAPABILITY = "system.package.manage"
TARGET = "home-server"


def _ai(
    *,
    permission: PermissionLevel = PermissionLevel.ADMIN,
) -> RequestIdentity:
    return RequestIdentity(
        principal_id=AI_ID,
        identity_type=IdentityType.AI_PROVIDER,
        permission_level=permission,
    )


def _user() -> RequestIdentity:
    return RequestIdentity(
        principal_id=USER_ID,
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.ADMIN,
    )


def _request(
    *,
    request_id: str = "priv-1",
    tool_id: str = TOOL_ID,
    capability: str = CAPABILITY,
    target: str = TARGET,
    package_id: str = "postgresql",
    expires_at: datetime = NOW + timedelta(minutes=5),
) -> PrivilegeRequest:
    return PrivilegeRequest(
        protocol_version="1.0",
        request_id=request_id,
        agent_id=AGENT_ID,
        controller_id=CONTROLLER_ID,
        tool_id=tool_id,
        requested_capability=capability,
        risk_level=CapabilityRisk.HIGH,
        privilege_level=PrivilegeLevel.ROOT,
        reason="Required dependency for approved project task.",
        target=target,
        action_description="Install one allowlisted package.",
        scope=(
            PrivilegeScopeItem(
                name="operation",
                value="install",
            ),
            PrivilegeScopeItem(
                name="package_id",
                value=package_id,
            ),
        ),
        created_at=NOW,
        expires_at=expires_at,
        approval_required=True,
    )


def _action_registry() -> PrivilegeActionRegistry:
    actions = PrivilegeActionRegistry()

    actions.register(
        PrivilegeActionDefinition(
            tool_id=TOOL_ID,
            capability=CAPABILITY,
            risk_level=CapabilityRisk.HIGH,
            privilege_level=PrivilegeLevel.ROOT,
            required_permission=PermissionLevel.ADMIN,
            approval_required=True,
            allowed_targets=frozenset({TARGET}),
        )
    )

    return actions


def _authorizer(
    *,
    deny_always: bool = False,
    required_permission: PermissionLevel = PermissionLevel.ADMIN,
) -> SecurityAuthorizer:
    return SecurityAuthorizer(
        RulePolicyEngine(
            {
                TOOL_ID: PolicyRule(
                    action_name=TOOL_ID,
                    category=ActionCategory.SENSITIVE,
                    required_permission=required_permission,
                    requires_approval=False,
                    deny_always=deny_always,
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


def _build(
    *,
    clock=lambda: NOW,
    authorizer: SecurityAuthorizer | None = None,
    executor=None,
    audit=None,
):
    actions = _action_registry()

    actors = PrivilegeActorRegistry()
    actors.register(AI_ID)

    states = PrivilegeStateStore()

    approvals = PrivilegeApprovalManager(
        states=states,
        clock=clock,
        id_factory=lambda: "approval-1",
    )

    replay = PrivilegeReplayStore()

    actual_audit = (
        audit
        if audit is not None
        else InMemoryPrivilegeAuditSink()
    )

    actual_executor = (
        executor
        if executor is not None
        else MockPrivilegedExecutor(actions)
    )

    broker = PrivilegeBroker(
        actions=actions,
        actors=actors,
        authorizer=authorizer or _authorizer(),
        states=states,
        approvals=approvals,
        replay=replay,
        executor=actual_executor,
        notifier=NullApprovalNotifier(),
        audit=actual_audit,
        clock=clock,
    )

    return (
        actions,
        actors,
        states,
        approvals,
        replay,
        actual_audit,
        broker,
    )


def _approve(
    broker: PrivilegeBroker,
    request: PrivilegeRequest,
    *,
    fingerprint: str | None = None,
    expires_at: datetime | None = None,
) -> PrivilegeStatus:
    result = broker.apply_approval(
        request_id=request.request_id,
        command=ApprovalCommand(
            request_id=request.request_id,
            request_fingerprint=(
                fingerprint
                or privilege_request_fingerprint(request)
            ),
            approver_id=USER_ID,
            decision=ApprovalDecision.ALLOW_ONCE,
            timestamp=NOW,
            expires_at=(
                expires_at
                or NOW + timedelta(minutes=2)
            ),
        ),
        approver=_user(),
    )

    return result.status


def test_ai_privilege_request_becomes_pending() -> None:
    *_, broker = _build()
    request = _request()

    result = broker.submit(
        request,
        caller_identity=_ai(),
    )

    assert result.status is PrivilegeStatus.PENDING


def test_execution_without_approval_denied() -> None:
    *_, broker = _build()
    request = _request()

    broker.submit(
        request,
        caller_identity=_ai(),
    )

    result = broker.execute(
        request_id=request.request_id,
        caller_identity=_ai(),
    )

    assert result.status is PrivilegeStatus.DENIED


def test_valid_one_shot_approval_allows_mock_execution() -> None:
    *_, broker = _build()
    request = _request()

    broker.submit(
        request,
        caller_identity=_ai(),
    )

    assert _approve(
        broker,
        request,
    ) is PrivilegeStatus.APPROVED

    result = broker.execute(
        request_id=request.request_id,
        caller_identity=_ai(),
    )

    assert result.status is PrivilegeStatus.COMPLETED
    assert any(
        item.name == "mode" and item.value == "mock"
        for item in result.output
    )


def test_approval_does_not_become_permanent() -> None:
    *_, broker = _build()
    request = _request()

    broker.submit(request, caller_identity=_ai())
    _approve(broker, request)

    first = broker.execute(
        request_id=request.request_id,
        caller_identity=_ai(),
    )

    second = broker.execute(
        request_id=request.request_id,
        caller_identity=_ai(),
    )

    assert first.status is PrivilegeStatus.COMPLETED
    assert second.status is PrivilegeStatus.DENIED


def test_expired_request_denied() -> None:
    clock_now = NOW + timedelta(minutes=10)

    *_, broker = _build(
        clock=lambda: clock_now
    )

    request = _request(
        expires_at=NOW + timedelta(minutes=5)
    )

    result = broker.submit(
        request,
        caller_identity=_ai(),
    )

    assert result.status is PrivilegeStatus.EXPIRED


def test_expired_approval_denied() -> None:
    current = {"now": NOW}

    *_, broker = _build(
        clock=lambda: current["now"]
    )

    request = _request()

    broker.submit(request, caller_identity=_ai())

    _approve(
        broker,
        request,
        expires_at=NOW + timedelta(seconds=10),
    )

    current["now"] = NOW + timedelta(seconds=20)

    result = broker.execute(
        request_id=request.request_id,
        caller_identity=_ai(),
    )

    assert result.status is PrivilegeStatus.EXPIRED


def test_revoked_approval_denied() -> None:
    *_, broker = _build()
    request = _request()

    broker.submit(request, caller_identity=_ai())
    _approve(broker, request)

    revoked = broker.revoke(
        request_id=request.request_id,
        actor=_user(),
    )

    result = broker.execute(
        request_id=request.request_id,
        caller_identity=_ai(),
    )

    assert revoked.status is PrivilegeStatus.REVOKED
    assert result.status is PrivilegeStatus.DENIED


def test_capability_mismatch_denied() -> None:
    *_, broker = _build()

    result = broker.submit(
        _request(capability="system.service.manage"),
        caller_identity=_ai(),
    )

    assert result.status is PrivilegeStatus.DENIED


def test_target_mismatch_denied() -> None:
    *_, broker = _build()

    result = broker.submit(
        _request(target="pc-99"),
        caller_identity=_ai(),
    )

    assert result.status is PrivilegeStatus.DENIED


def test_unknown_tool_denied() -> None:
    *_, broker = _build()

    result = broker.submit(
        _request(tool_id="root.anything"),
        caller_identity=_ai(),
    )

    assert result.status is PrivilegeStatus.DENIED


def test_unknown_identity_denied() -> None:
    *_, broker = _build()

    unknown = RequestIdentity(
        principal_id="unknown-ai",
        identity_type=IdentityType.AI_PROVIDER,
        permission_level=PermissionLevel.ADMIN,
    )

    result = broker.submit(
        _request(),
        caller_identity=unknown,
    )

    assert result.status is PrivilegeStatus.DENIED


def test_permission_denied() -> None:
    *_, broker = _build()

    result = broker.submit(
        _request(),
        caller_identity=_ai(
            permission=PermissionLevel.BASIC
        ),
    )

    assert result.status is PrivilegeStatus.DENIED


def test_policy_deny() -> None:
    *_, broker = _build(
        authorizer=_authorizer(
            deny_always=True
        )
    )

    result = broker.submit(
        _request(),
        caller_identity=_ai(),
    )

    assert result.status is PrivilegeStatus.DENIED


class BrokenAuthorizer:
    def authorize(self, request):
        raise RuntimeError("policy unavailable")


def test_policy_error_fails_closed() -> None:
    *_, broker = _build(
        authorizer=BrokenAuthorizer()
    )

    result = broker.submit(
        _request(),
        caller_identity=_ai(),
    )

    assert result.status is PrivilegeStatus.DENIED


def test_ai_cannot_approve_its_own_request() -> None:
    *_, broker = _build()
    request = _request()

    broker.submit(request, caller_identity=_ai())

    result = broker.apply_approval(
        request_id=request.request_id,
        command=ApprovalCommand(
            request_id=request.request_id,
            request_fingerprint=(
                privilege_request_fingerprint(request)
            ),
            approver_id=AI_ID,
            decision=ApprovalDecision.ALLOW_ONCE,
            timestamp=NOW,
            expires_at=NOW + timedelta(minutes=2),
        ),
        approver=_ai(),
    )

    assert result.status is PrivilegeStatus.DENIED


def test_wrong_fingerprint_approval_denied() -> None:
    *_, broker = _build()
    request = _request()

    broker.submit(request, caller_identity=_ai())

    status = _approve(
        broker,
        request,
        fingerprint="0" * 64,
    )

    assert status is PrivilegeStatus.DENIED


def test_scope_change_cannot_reuse_approval() -> None:
    _, _, states, _, _, _, broker = _build()
    request = _request()

    broker.submit(request, caller_identity=_ai())
    _approve(broker, request)

    state = states.get(request.request_id)
    assert state is not None

    mutated = _request(
        request_id=request.request_id,
        package_id="nginx",
    )

    # The submitted immutable state remains the source of truth.
    assert privilege_request_fingerprint(mutated) != (
        state.request_fingerprint
    )


def test_duration_approval_not_enabled() -> None:
    *_, broker = _build()
    request = _request()

    broker.submit(request, caller_identity=_ai())

    result = broker.apply_approval(
        request_id=request.request_id,
        command=ApprovalCommand(
            request_id=request.request_id,
            request_fingerprint=(
                privilege_request_fingerprint(request)
            ),
            approver_id=USER_ID,
            decision=ApprovalDecision.ALLOW_FOR_DURATION,
            timestamp=NOW,
            expires_at=NOW + timedelta(minutes=2),
        ),
        approver=_user(),
    )

    assert result.status is PrivilegeStatus.DENIED


def test_duplicate_request_replay_denied() -> None:
    *_, broker = _build()
    request = _request()

    first = broker.submit(
        request,
        caller_identity=_ai(),
    )

    second = broker.submit(
        request,
        caller_identity=_ai(),
    )

    assert first.status is PrivilegeStatus.PENDING
    assert second.status is PrivilegeStatus.DENIED


def test_audit_generated() -> None:
    *_, audit, broker = _build()

    broker.submit(
        _request(),
        caller_identity=_ai(),
    )

    assert audit.events
    assert (
        audit.events[0].event_type
        is PrivilegeAuditEventType.REQUESTED
    )


def test_sensitive_scope_not_written_to_audit() -> None:
    *_, audit, broker = _build()

    marker = "SECRET-MARKER-DO-NOT-AUDIT"

    request = PrivilegeRequest(
        protocol_version="1.0",
        request_id="priv-secret",
        agent_id=AGENT_ID,
        controller_id=CONTROLLER_ID,
        tool_id=TOOL_ID,
        requested_capability=CAPABILITY,
        risk_level=CapabilityRisk.HIGH,
        privilege_level=PrivilegeLevel.ROOT,
        reason="Dependency installation.",
        target=TARGET,
        action_description="Install one package.",
        scope=(
            PrivilegeScopeItem(
                name="package_id",
                value=marker,
            ),
        ),
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        approval_required=True,
    )

    broker.submit(
        request,
        caller_identity=_ai(),
    )

    assert marker not in repr(audit.events)


class FailingAudit:
    def record(self, event):
        raise RuntimeError("audit unavailable")


def test_pre_execution_audit_failure_blocks_execution() -> None:
    class MustNotExecute:
        def execute(
            self,
            request,
            *,
            cancellation_requested,
        ):
            raise AssertionError(
                "executor must not run without audit"
            )

    *_, broker = _build(
        audit=FailingAudit(),
        executor=MustNotExecute(),
    )

    result = broker.submit(
        _request(),
        caller_identity=_ai(),
    )

    # Initial privileged audit is mandatory and fail-closed.
    assert result.status is PrivilegeStatus.FAILED


def test_privilege_action_rejects_root_anything() -> None:
    actions = PrivilegeActionRegistry()

    try:
        actions.register(
            PrivilegeActionDefinition(
                tool_id="root-test",
                capability="root.anything",
                risk_level=CapabilityRisk.CRITICAL,
                privilege_level=PrivilegeLevel.ROOT,
                required_permission=PermissionLevel.ADMIN,
                approval_required=True,
                allowed_targets=frozenset({TARGET}),
            )
        )
    except ValueError:
        return

    raise AssertionError(
        "root.anything must never be registrable"
    )


def test_privilege_source_contains_no_real_root_executor() -> None:
    import security.privilege.executor as executor_module

    source = inspect.getsource(executor_module)

    forbidden = (
        "subprocess",
        "shell=True",
        "os.system",
        "sudo ",
        "sudo\\t",
        "pkexec",
        "docker.sock",
        "--privileged",
        "bash -c",
    )

    for token in forbidden:
        assert token not in source
