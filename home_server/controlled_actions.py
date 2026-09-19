"""Controlled PHASE 12 PC action routing through the Agent layer."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from agents.manager import AgentToolManager
from home_server.action_binding import validate_controlled_target
from interfaces.agent import (
    AgentAuthenticationMetadata,
    AgentRequest,
    AgentResponseStatus,
)
from interfaces.security import RequestIdentity
from safe_tools.catalog import APP_LAUNCH, BROWSER_OPEN_URL
from tool_runtime.contracts import ToolValue


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ControlledActionStatus(StrEnum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    EXPIRED = "expired"
    REVOKED = "revoked"


class ControlledActionErrorCode(StrEnum):
    INVALID_REQUEST = "INVALID_REQUEST"
    EXPIRED = "EXPIRED"
    REJECTED = "REJECTED"
    TIMEOUT = "TIMEOUT"
    DISCONNECTED = "DISCONNECTED"
    EXECUTION_FAILED = "EXECUTION_FAILED"


@dataclass(frozen=True, slots=True)
class ControlledPcActionRequest:
    protocol_version: str
    request_id: str
    controller_id: str
    agent_id: str
    tool_id: str
    capability: str
    target: str
    payload: tuple[ToolValue, ...]
    created_at: datetime
    expires_at: datetime
    agent_authentication: AgentAuthenticationMetadata
    approval_id: str | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("protocol_version", self.protocol_version),
            ("request_id", self.request_id),
            ("controller_id", self.controller_id),
            ("agent_id", self.agent_id),
            ("tool_id", self.tool_id),
            ("capability", self.capability),
            ("target", self.target),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a non-empty normalized string."
                )

        if self.created_at.tzinfo is None:
            raise ValueError(
                "created_at must be timezone-aware."
            )

        if self.expires_at.tzinfo is None:
            raise ValueError(
                "expires_at must be timezone-aware."
            )

        if self.expires_at <= self.created_at:
            raise ValueError(
                "expires_at must be after created_at."
            )

        names = tuple(
            item.name
            for item in self.payload
        )

        if len(names) != len(set(names)):
            raise ValueError(
                "duplicate controlled action payload fields."
            )


@dataclass(frozen=True, slots=True)
class ControlledPcActionResult:
    request_id: str
    agent_id: str
    status: ControlledActionStatus
    timestamp: datetime
    result: tuple[ToolValue, ...] = ()
    error_code: ControlledActionErrorCode | None = None
    error: str | None = None


class ControlledPcActionRouter:
    """Restricted Home Server route into AgentToolManager."""

    def __init__(
        self,
        *,
        controller_id: str,
        manager: AgentToolManager,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if not controller_id.strip():
            raise ValueError(
                "controller_id must not be empty."
            )

        self._controller_id = controller_id
        self._manager = manager
        self._clock = clock

    def execute(
        self,
        request: ControlledPcActionRequest,
        *,
        caller_identity: RequestIdentity,
    ) -> ControlledPcActionResult:
        now = self._clock()

        if request.controller_id != self._controller_id:
            return self._reject(
                request,
                ControlledActionErrorCode.REJECTED,
                "Controller identity mismatch.",
                timestamp=now,
            )

        if request.created_at > now:
            return self._reject(
                request,
                ControlledActionErrorCode.INVALID_REQUEST,
                "Controlled action timestamp is in the future.",
                timestamp=now,
            )

        if request.expires_at <= now:
            return ControlledPcActionResult(
                request_id=request.request_id,
                agent_id=request.agent_id,
                status=ControlledActionStatus.EXPIRED,
                timestamp=now,
                error_code=ControlledActionErrorCode.EXPIRED,
                error="Controlled action expired.",
            )

        if request.tool_id not in {
            BROWSER_OPEN_URL,
            APP_LAUNCH,
        }:
            return self._reject(
                request,
                ControlledActionErrorCode.REJECTED,
                "Tool is not a controlled PC action.",
                timestamp=now,
            )

        if request.capability != request.tool_id:
            return self._reject(
                request,
                ControlledActionErrorCode.REJECTED,
                "Capability does not match controlled tool.",
                timestamp=now,
            )

        if not validate_controlled_target(
            tool_id=request.tool_id,
            target=request.target,
            payload=request.payload,
        ):
            return self._reject(
                request,
                ControlledActionErrorCode.REJECTED,
                "Controlled action target binding mismatch.",
                timestamp=now,
            )

        response = self._manager.execute(
            AgentRequest(
                protocol_version=request.protocol_version,
                request_id=request.request_id,
                agent_id=request.agent_id,
                timestamp=request.created_at,
                action=request.tool_id,
                requested_capability=request.capability,
                authentication=request.agent_authentication,
                parameters={
                    item.name: item.value
                    for item in request.payload
                },
                approval_id=request.approval_id,
                expires_at=request.expires_at,
                target=request.target,
            ),
            caller_identity=caller_identity,
        )

        output = tuple(
            ToolValue(
                name=name,
                value=value,
            )
            for name, value in (
                response.result or {}
            ).items()
        )

        if response.status is AgentResponseStatus.SUCCESS:
            return ControlledPcActionResult(
                request_id=request.request_id,
                agent_id=request.agent_id,
                status=ControlledActionStatus.COMPLETED,
                timestamp=response.timestamp,
                result=output,
            )

        if response.status is AgentResponseStatus.DENIED:
            return self._reject(
                request,
                ControlledActionErrorCode.REJECTED,
                response.error
                or "Controlled action rejected.",
                timestamp=response.timestamp,
            )

        if response.status is AgentResponseStatus.TIMEOUT:
            error_code = ControlledActionErrorCode.TIMEOUT
        elif response.status is AgentResponseStatus.DISCONNECTED:
            error_code = (
                ControlledActionErrorCode.DISCONNECTED
            )
        else:
            error_code = (
                ControlledActionErrorCode.EXECUTION_FAILED
            )

        return ControlledPcActionResult(
            request_id=request.request_id,
            agent_id=request.agent_id,
            status=ControlledActionStatus.FAILED,
            timestamp=response.timestamp,
            result=output,
            error_code=error_code,
            error=response.error
            or "Controlled action execution failed.",
        )

    def _reject(
        self,
        request: ControlledPcActionRequest,
        error_code: ControlledActionErrorCode,
        reason: str,
        *,
        timestamp: datetime,
    ) -> ControlledPcActionResult:
        return ControlledPcActionResult(
            request_id=request.request_id,
            agent_id=request.agent_id,
            status=ControlledActionStatus.REJECTED,
            timestamp=timestamp,
            error_code=error_code,
            error=reason,
        )
