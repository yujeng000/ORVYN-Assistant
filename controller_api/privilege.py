"""Authenticated API adapter for privileged approval decisions."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from hmac import compare_digest
from typing import Protocol

from controller_api.contracts import ApiParameter, ApiPayload
from controller_api.policy import (
    API_PRIVILEGE_APPROVE,
    API_PRIVILEGE_DENY,
    API_PRIVILEGE_REVOKE,
)
from controller_api.tools import (
    ApiToolContext,
    ApiToolDefinition,
    ApiToolRegistry,
)
from interfaces.security import RequestIdentity
from security.privilege.contracts import (
    ApprovalCommand,
    ApprovalDecision,
    PrivilegeResult,
    PrivilegeStatus,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class PrivilegeRequestView(Protocol):
    expires_at: datetime


class PrivilegeStateView(Protocol):
    request: PrivilegeRequestView
    request_fingerprint: str


class PrivilegeStateLookup(Protocol):
    def get(
        self,
        request_id: str,
    ) -> PrivilegeStateView | None:
        ...


class PrivilegeDecisionBroker(Protocol):
    def apply_approval(
        self,
        *,
        request_id: str,
        command: ApprovalCommand,
        approver: RequestIdentity,
    ) -> PrivilegeResult:
        ...

    def revoke(
        self,
        *,
        request_id: str,
        actor: RequestIdentity,
    ) -> PrivilegeResult:
        ...


class PrivilegeApiOperation(StrEnum):
    APPROVE = "approve"
    DENY = "deny"
    REVOKE = "revoke"


@dataclass(frozen=True, slots=True)
class _DecisionPayload:
    request_id: str
    request_fingerprint: str
    decision: str


_REQUIRED_FIELDS = frozenset(
    {
        "request_id",
        "request_fingerprint",
        "decision",
    }
)

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class PrivilegeDecisionApiTool:
    def __init__(
        self,
        *,
        operation: PrivilegeApiOperation,
        broker: PrivilegeDecisionBroker,
        states: PrivilegeStateLookup,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._operation = operation
        self._broker = broker
        self._states = states
        self._clock = clock

    def execute(
        self,
        payload: ApiPayload,
        *,
        context: ApiToolContext,
    ) -> tuple[ApiParameter, ...]:
        try:
            decision = self._parse_payload(payload)
        except ValueError:
            return self._local_result(
                request_id="<invalid>",
                status=PrivilegeStatus.DENIED,
                processed=False,
                error="Invalid privilege decision payload.",
            )

        if context.client_id != context.identity.principal_id:
            return self._local_result(
                request_id=decision.request_id,
                status=PrivilegeStatus.DENIED,
                processed=False,
                error="Authenticated identity mismatch.",
            )

        expected_decision = {
            PrivilegeApiOperation.APPROVE: "allow_once",
            PrivilegeApiOperation.DENY: "deny",
            PrivilegeApiOperation.REVOKE: "revoke",
        }[self._operation]

        if decision.decision != expected_decision:
            return self._local_result(
                request_id=decision.request_id,
                status=PrivilegeStatus.DENIED,
                processed=False,
                error="Privilege decision does not match API action.",
            )

        state = self._states.get(decision.request_id)

        if state is None:
            return self._local_result(
                request_id=decision.request_id,
                status=PrivilegeStatus.DENIED,
                processed=False,
                error="Unknown privilege request.",
            )

        if not compare_digest(
            decision.request_fingerprint,
            state.request_fingerprint,
        ):
            return self._local_result(
                request_id=decision.request_id,
                status=PrivilegeStatus.DENIED,
                processed=False,
                error="Privilege request fingerprint mismatch.",
            )

        now = self._clock()

        if now.tzinfo is None:
            return self._local_result(
                request_id=decision.request_id,
                status=PrivilegeStatus.DENIED,
                processed=False,
                error="Privilege decision clock is invalid.",
            )

        if state.request.expires_at.tzinfo is None:
            return self._local_result(
                request_id=decision.request_id,
                status=PrivilegeStatus.DENIED,
                processed=False,
                error="Privilege request expiration is invalid.",
            )

        if state.request.expires_at <= now:
            return self._local_result(
                request_id=decision.request_id,
                status=PrivilegeStatus.EXPIRED,
                processed=False,
                error="Privilege request expired.",
            )

        if self._operation is PrivilegeApiOperation.REVOKE:
            result = self._broker.revoke(
                request_id=decision.request_id,
                actor=context.identity,
            )
            return self._broker_result(result)

        approval_decision = (
            ApprovalDecision.ALLOW_ONCE
            if self._operation is PrivilegeApiOperation.APPROVE
            else ApprovalDecision.DENY
        )

        command = ApprovalCommand(
            request_id=decision.request_id,
            request_fingerprint=decision.request_fingerprint,
            approver_id=context.identity.principal_id,
            decision=approval_decision,
            timestamp=now,
            expires_at=(
                state.request.expires_at
                if approval_decision is ApprovalDecision.ALLOW_ONCE
                else None
            ),
        )

        result = self._broker.apply_approval(
            request_id=decision.request_id,
            command=command,
            approver=context.identity,
        )

        return self._broker_result(result)

    @staticmethod
    def _parse_payload(
        payload: ApiPayload,
    ) -> _DecisionPayload:
        fields = {
            parameter.name: parameter.value
            for parameter in payload.parameters
        }

        if frozenset(fields) != _REQUIRED_FIELDS:
            raise ValueError(
                "privilege decision fields are invalid."
            )

        request_id = fields["request_id"]
        fingerprint = fields["request_fingerprint"]
        decision = fields["decision"]

        if (
            not isinstance(request_id, str)
            or not request_id.strip()
            or not isinstance(fingerprint, str)
            or not fingerprint.strip()
            or not isinstance(decision, str)
            or not decision.strip()
        ):
            raise ValueError(
                "privilege decision values are invalid."
            )

        if _SHA256_PATTERN.fullmatch(fingerprint) is None:
            raise ValueError(
                "privilege fingerprint format is invalid."
            )

        return _DecisionPayload(
            request_id=request_id,
            request_fingerprint=fingerprint,
            decision=decision,
        )

    @staticmethod
    def _broker_result(
        result: PrivilegeResult,
    ) -> tuple[ApiParameter, ...]:
        parameters = [
            ApiParameter(
                name="request_id",
                value=result.request_id,
            ),
            ApiParameter(
                name="status",
                value=result.status.value,
            ),
            ApiParameter(
                name="processed",
                value=True,
            ),
        ]

        if result.error is not None:
            parameters.append(
                ApiParameter(
                    name="error",
                    value=result.error,
                )
            )

        return tuple(parameters)

    @staticmethod
    def _local_result(
        *,
        request_id: str,
        status: PrivilegeStatus,
        processed: bool,
        error: str,
    ) -> tuple[ApiParameter, ...]:
        return (
            ApiParameter(
                name="request_id",
                value=request_id,
            ),
            ApiParameter(
                name="status",
                value=status.value,
            ),
            ApiParameter(
                name="processed",
                value=processed,
            ),
            ApiParameter(
                name="error",
                value=error,
            ),
        )


def register_privilege_api_tools(
    registry: ApiToolRegistry,
    *,
    broker: PrivilegeDecisionBroker,
    states: PrivilegeStateLookup,
    clock: Callable[[], datetime] = _utc_now,
) -> None:
    definitions = (
        (
            API_PRIVILEGE_APPROVE,
            PrivilegeApiOperation.APPROVE,
        ),
        (
            API_PRIVILEGE_DENY,
            PrivilegeApiOperation.DENY,
        ),
        (
            API_PRIVILEGE_REVOKE,
            PrivilegeApiOperation.REVOKE,
        ),
    )

    for action, operation in definitions:
        registry.register(
            ApiToolDefinition(
                action=action,
                contextual_handler=PrivilegeDecisionApiTool(
                    operation=operation,
                    broker=broker,
                    states=states,
                    clock=clock,
                ),
            )
        )
