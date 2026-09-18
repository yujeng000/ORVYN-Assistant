"""Typed contracts for privileged action requests and approvals."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from agents.capabilities import CapabilityRisk

type PrivilegeScalar = str | int | float | bool | None


class PrivilegeLevel(StrEnum):
    NONE = "none"
    USER = "user"
    ADMIN = "admin"
    ROOT = "root"


class PrivilegeStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"
    REVOKED = "revoked"


class ApprovalDecision(StrEnum):
    ALLOW_ONCE = "allow_once"
    ALLOW_FOR_DURATION = "allow_for_duration"
    DENY = "deny"


class ApprovalStatus(StrEnum):
    ACTIVE = "active"
    CONSUMED = "consumed"
    DENIED = "denied"
    EXPIRED = "expired"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class PrivilegeScopeItem:
    name: str
    value: PrivilegeScalar

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("scope item name must not be empty.")


@dataclass(frozen=True, slots=True)
class PrivilegeRequest:
    protocol_version: str
    request_id: str
    agent_id: str
    controller_id: str
    tool_id: str
    requested_capability: str
    risk_level: CapabilityRisk
    privilege_level: PrivilegeLevel
    reason: str
    target: str
    action_description: str
    scope: tuple[PrivilegeScopeItem, ...]
    created_at: datetime
    expires_at: datetime
    approval_required: bool
    status: PrivilegeStatus = PrivilegeStatus.PENDING

    def __post_init__(self) -> None:
        for name, value in (
            ("protocol_version", self.protocol_version),
            ("request_id", self.request_id),
            ("agent_id", self.agent_id),
            ("controller_id", self.controller_id),
            ("tool_id", self.tool_id),
            ("requested_capability", self.requested_capability),
            ("reason", self.reason),
            ("target", self.target),
            ("action_description", self.action_description),
        ):
            if not value.strip():
                raise ValueError(f"{name} must not be empty.")

        if self.created_at.tzinfo is None:
            raise ValueError("created_at must be timezone-aware.")

        if self.expires_at.tzinfo is None:
            raise ValueError("expires_at must be timezone-aware.")

        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at.")

        if self.status is not PrivilegeStatus.PENDING:
            raise ValueError(
                "new privilege requests must start PENDING."
            )

        names = [item.name for item in self.scope]

        if len(names) != len(set(names)):
            raise ValueError("duplicate privilege scope fields.")


@dataclass(frozen=True, slots=True)
class ApprovalCommand:
    request_id: str
    request_fingerprint: str
    approver_id: str
    decision: ApprovalDecision
    timestamp: datetime
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.request_id.strip():
            raise ValueError("request_id must not be empty.")

        if not self.request_fingerprint.strip():
            raise ValueError(
                "request_fingerprint must not be empty."
            )

        if not self.approver_id.strip():
            raise ValueError("approver_id must not be empty.")

        if self.timestamp.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware.")

        if (
            self.expires_at is not None
            and self.expires_at.tzinfo is None
        ):
            raise ValueError(
                "approval expires_at must be timezone-aware."
            )


@dataclass(frozen=True, slots=True)
class PrivilegeResultItem:
    name: str
    value: PrivilegeScalar

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("result item name must not be empty.")


@dataclass(frozen=True, slots=True)
class PrivilegeResult:
    request_id: str
    status: PrivilegeStatus
    timestamp: datetime
    output: tuple[PrivilegeResultItem, ...] = ()
    error: str | None = None


def privilege_request_fingerprint(
    request: PrivilegeRequest,
) -> str:
    """Hash all fields that must remain immutable after approval."""

    payload = {
        "protocol_version": request.protocol_version,
        "request_id": request.request_id,
        "agent_id": request.agent_id,
        "controller_id": request.controller_id,
        "tool_id": request.tool_id,
        "requested_capability": request.requested_capability,
        "risk_level": request.risk_level.value,
        "privilege_level": request.privilege_level.value,
        "reason": request.reason,
        "target": request.target,
        "action_description": request.action_description,
        "scope": [
            {
                "name": item.name,
                "value": item.value,
            }
            for item in request.scope
        ],
        "created_at": request.created_at.isoformat(),
        "expires_at": request.expires_at.isoformat(),
        "approval_required": request.approval_required,
    }

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")

    return hashlib.sha256(canonical).hexdigest()
