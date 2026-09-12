"""Security, policy, permission, and fail-closed tests."""

from datetime import UTC, datetime, timedelta
from typing import Any, cast

from interfaces.security import (
    ApprovalRecord,
    AuthorizationDecision,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
    SecurityRequest,
)
from policy.engine import RulePolicyEngine
from policy.rules import default_policy_rules
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker

NOW = datetime(2026, 9, 12, 12, 0, tzinfo=UTC)


def _identity(
    *,
    principal_id: str = "test-user",
    identity_type: IdentityType = IdentityType.USER,
    permission: PermissionLevel = PermissionLevel.BASIC,
) -> RequestIdentity:
    return RequestIdentity(
        principal_id=principal_id,
        identity_type=identity_type,
        permission_level=permission,
    )


def _build_authorizer(
    store: InMemoryApprovalStore | None = None,
) -> tuple[SecurityAuthorizer, InMemoryAuditSink]:
    approval_store = store or InMemoryApprovalStore()
    audit = InMemoryAuditSink()

    checker = StrictPermissionChecker(
        approval_store,
        clock=lambda: NOW,
    )

    authorizer = SecurityAuthorizer(
        RulePolicyEngine(default_policy_rules()),
        checker,
        audit,
        clock=lambda: NOW,
    )

    return authorizer, audit


def test_known_safe_action_is_allowed() -> None:
    authorizer, _ = _build_authorizer()

    result = authorizer.authorize(
        SecurityRequest(
            request_id="request-safe",
            identity=_identity(),
            action_name="foundation.status.read",
        )
    )

    assert result.decision is AuthorizationDecision.ALLOW


def test_unknown_action_is_denied() -> None:
    authorizer, _ = _build_authorizer()

    result = authorizer.authorize(
        SecurityRequest(
            request_id="request-unknown",
            identity=_identity(permission=PermissionLevel.ADMIN),
            action_name="unknown.action",
        )
    )

    assert result.decision is AuthorizationDecision.DENY


def test_sensitive_action_without_approval_is_denied() -> None:
    authorizer, _ = _build_authorizer()

    result = authorizer.authorize(
        SecurityRequest(
            request_id="request-sensitive",
            identity=_identity(),
            action_name="tool.sensitive.execute",
        )
    )

    assert result.decision is AuthorizationDecision.DENY


def test_sensitive_action_with_valid_approval_is_allowed() -> None:
    store = InMemoryApprovalStore()
    store.add(
        ApprovalRecord(
            approval_id="approval-1",
            request_id="request-sensitive",
            action_name="tool.sensitive.execute",
            approved_by="human-owner",
            approver_type=IdentityType.USER,
            granted_permission=PermissionLevel.SENSITIVE,
            expires_at=NOW + timedelta(minutes=5),
        )
    )

    authorizer, _ = _build_authorizer(store)

    result = authorizer.authorize(
        SecurityRequest(
            request_id="request-sensitive",
            identity=_identity(),
            action_name="tool.sensitive.execute",
            approval_id="approval-1",
        )
    )

    assert result.decision is AuthorizationDecision.ALLOW


def test_malformed_request_is_denied() -> None:
    authorizer, _ = _build_authorizer()

    malformed = SecurityRequest(
        request_id="malformed",
        identity=_identity(),
        action_name="foundation.status.read",
    )

    object.__setattr__(malformed, "identity", cast(Any, None))

    result = authorizer.authorize(malformed)

    assert result.decision is AuthorizationDecision.DENY


class BrokenPolicy:
    def evaluate(self, request: SecurityRequest) -> Any:
        raise RuntimeError("intentional policy failure")


def test_policy_error_fails_closed() -> None:
    store = InMemoryApprovalStore()
    audit = InMemoryAuditSink()

    checker = StrictPermissionChecker(store, clock=lambda: NOW)

    authorizer = SecurityAuthorizer(
        BrokenPolicy(),
        checker,
        audit,
        clock=lambda: NOW,
    )

    result = authorizer.authorize(
        SecurityRequest(
            request_id="policy-error",
            identity=_identity(),
            action_name="foundation.status.read",
        )
    )

    assert result.decision is AuthorizationDecision.DENY


def test_ai_provider_cannot_bypass_permission_policy() -> None:
    authorizer, _ = _build_authorizer()

    provider_identity = _identity(
        principal_id="deepseek-provider",
        identity_type=IdentityType.AI_PROVIDER,
        permission=PermissionLevel.ADMIN,
    )

    result = authorizer.authorize(
        SecurityRequest(
            request_id="provider-bypass",
            identity=provider_identity,
            action_name="security.permission.change",
        )
    )

    assert result.decision is AuthorizationDecision.DENY


def test_permission_escalation_is_denied() -> None:
    authorizer, _ = _build_authorizer()

    result = authorizer.authorize(
        SecurityRequest(
            request_id="permission-escalation",
            identity=_identity(permission=PermissionLevel.ADMIN),
            action_name="security.permission.change",
        )
    )

    assert result.decision is AuthorizationDecision.DENY


def test_audit_event_created_for_decision() -> None:
    authorizer, audit = _build_authorizer()

    request = SecurityRequest(
        request_id="audit-request",
        identity=_identity(),
        action_name="foundation.status.read",
    )

    result = authorizer.authorize(request)

    assert result.decision is AuthorizationDecision.ALLOW
    assert len(audit.events) == 1

    event = audit.events[0]

    assert event.request_id == "audit-request"
    assert event.action_name == "foundation.status.read"
    assert event.decision is AuthorizationDecision.ALLOW
    assert event.timestamp == NOW


def test_self_approval_is_denied() -> None:
    store = InMemoryApprovalStore()
    store.add(
        ApprovalRecord(
            approval_id="self-approval",
            request_id="self-request",
            action_name="tool.sensitive.execute",
            approved_by="test-user",
            approver_type=IdentityType.USER,
            granted_permission=PermissionLevel.SENSITIVE,
            expires_at=NOW + timedelta(minutes=5),
        )
    )

    authorizer, _ = _build_authorizer(store)

    result = authorizer.authorize(
        SecurityRequest(
            request_id="self-request",
            identity=_identity(principal_id="test-user"),
            action_name="tool.sensitive.execute",
            approval_id="self-approval",
        )
    )

    assert result.decision is AuthorizationDecision.DENY
