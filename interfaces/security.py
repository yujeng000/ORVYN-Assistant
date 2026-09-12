"""Provider-neutral security contracts for ORVYN-Assistant."""

from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Protocol


class IdentityType(StrEnum):
    """Origin/type of a security principal."""

    USER = "user"
    AI_PROVIDER = "ai_provider"
    SERVICE = "service"


class ActionCategory(StrEnum):
    """High-level action classification."""

    READ_ONLY = "read_only"
    SENSITIVE = "sensitive"
    PERMISSION_MANAGEMENT = "permission_management"


class PermissionLevel(IntEnum):
    """Increasing permission levels used by the security layer."""

    NONE = 0
    BASIC = 10
    SENSITIVE = 20
    ADMIN = 30


class PolicyDecision(StrEnum):
    """Decision produced by the policy engine."""

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class AuthorizationDecision(StrEnum):
    """Final authorization result."""

    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class RequestIdentity:
    """Identity associated with a security request."""

    principal_id: str
    identity_type: IdentityType
    permission_level: PermissionLevel

    def __post_init__(self) -> None:
        if not self.principal_id.strip():
            raise ValueError("principal_id must not be empty.")


@dataclass(frozen=True, slots=True)
class SecurityRequest:
    """Request submitted to the security authorization layer."""

    request_id: str
    identity: RequestIdentity
    action_name: str
    approval_id: str | None = None

    def __post_init__(self) -> None:
        if not self.request_id.strip():
            raise ValueError("request_id must not be empty.")

        if not self.action_name.strip():
            raise ValueError("action_name must not be empty.")


@dataclass(frozen=True, slots=True)
class PolicyEvaluation:
    """Trusted policy-engine result."""

    decision: PolicyDecision
    category: ActionCategory
    required_permission: PermissionLevel
    reason: str


@dataclass(frozen=True, slots=True)
class AuthorizationResult:
    """Final fail-closed authorization result."""

    decision: AuthorizationDecision
    reason: str

    @property
    def allowed(self) -> bool:
        return self.decision is AuthorizationDecision.ALLOW


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    """Approval issued outside the AI-provider boundary."""

    approval_id: str
    request_id: str
    action_name: str
    approved_by: str
    approver_type: IdentityType
    granted_permission: PermissionLevel
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """Security decision suitable for an audit sink."""

    timestamp: datetime
    request_id: str
    principal_id: str
    action_name: str
    decision: AuthorizationDecision
    reason: str


class PolicyEngine(Protocol):
    """Contract for policy evaluation."""

    def evaluate(self, request: SecurityRequest) -> PolicyEvaluation:
        """Evaluate a security request."""
        ...


class PermissionChecker(Protocol):
    """Contract for permission enforcement."""

    def check(
        self,
        request: SecurityRequest,
        evaluation: PolicyEvaluation,
    ) -> AuthorizationResult:
        """Convert policy evaluation into a final decision."""
        ...


class ApprovalStore(Protocol):
    """Trusted approval lookup boundary."""

    def get(self, approval_id: str) -> ApprovalRecord | None:
        """Return an approval by ID, or None."""
        ...


class AuditSink(Protocol):
    """Security audit sink."""

    def record(self, event: AuditEvent) -> None:
        """Persist or collect a security audit event."""
        ...
