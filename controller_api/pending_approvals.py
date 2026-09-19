"""Read-only authenticated API view of pending privilege approvals."""

from collections.abc import Callable
from datetime import UTC, datetime
from hmac import compare_digest
from typing import Protocol

from controller_api.contracts import ApiParameter, ApiPayload
from controller_api.policy import API_PRIVILEGE_PENDING_READ
from controller_api.tools import (
    ApiToolContext,
    ApiToolDefinition,
    ApiToolRegistry,
)
from security.privilege.contracts import (
    PrivilegeRequest,
    PrivilegeStatus,
    privilege_request_fingerprint,
)
from security.privilege.notifier import PendingApprovalInbox


def _utc_now() -> datetime:
    return datetime.now(UTC)


class PendingStateView(Protocol):
    request_fingerprint: str
    status: PrivilegeStatus


class PendingStateLookup(Protocol):
    def get(
        self,
        request_id: str,
    ) -> PendingStateView | None:
        ...


class PendingApprovalApiTool:
    """Expose approval metadata without granting authority to the APK."""

    def __init__(
        self,
        *,
        inbox: PendingApprovalInbox,
        states: PendingStateLookup,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._inbox = inbox
        self._states = states
        self._clock = clock

    def execute(
        self,
        payload: ApiPayload,
        *,
        context: ApiToolContext,
    ) -> tuple[ApiParameter, ...]:
        if payload.parameters:
            return self._safe_error(
                "Pending approval query must not contain parameters."
            )

        if context.client_id != context.identity.principal_id:
            return self._safe_error(
                "Authenticated identity mismatch."
            )

        now = self._clock()

        if now.tzinfo is None:
            return self._safe_error(
                "Pending approval clock is invalid."
            )

        pending: list[
            tuple[
                PrivilegeRequest,
                str,
                PrivilegeStatus,
            ]
        ] = []

        for request in self._inbox.pending_requests():
            state = self._states.get(request.request_id)

            if state is None:
                continue

            if state.status is not PrivilegeStatus.PENDING:
                continue

            if request.expires_at <= now:
                continue

            computed = privilege_request_fingerprint(request)

            if not compare_digest(
                computed,
                state.request_fingerprint,
            ):
                return self._safe_error(
                    "Pending approval integrity check failed."
                )

            pending.append(
                (
                    request,
                    state.request_fingerprint,
                    state.status,
                )
            )

        if not pending:
            return (
                ApiParameter(
                    name="pending",
                    value=False,
                ),
                ApiParameter(
                    name="pending_count",
                    value=0,
                ),
            )

        request, fingerprint, status = pending[0]

        result: list[ApiParameter] = [
            ApiParameter(
                name="pending",
                value=True,
            ),
            ApiParameter(
                name="pending_count",
                value=len(pending),
            ),
            ApiParameter(
                name="request_id",
                value=request.request_id,
            ),
            ApiParameter(
                name="request_fingerprint",
                value=fingerprint,
            ),
            ApiParameter(
                name="tool_id",
                value=request.tool_id,
            ),
            ApiParameter(
                name="capability",
                value=request.requested_capability,
            ),
            ApiParameter(
                name="risk_level",
                value=request.risk_level.value,
            ),
            ApiParameter(
                name="privilege_level",
                value=request.privilege_level.value,
            ),
            ApiParameter(
                name="reason",
                value=request.reason,
            ),
            ApiParameter(
                name="target",
                value=request.target,
            ),
            ApiParameter(
                name="action_description",
                value=request.action_description,
            ),
            ApiParameter(
                name="status",
                value=status.value,
            ),
            ApiParameter(
                name="created_at",
                value=request.created_at.isoformat(),
            ),
            ApiParameter(
                name="expires_at",
                value=request.expires_at.isoformat(),
            ),
            ApiParameter(
                name="scope_count",
                value=len(request.scope),
            ),
        ]

        for index, item in enumerate(request.scope):
            result.extend(
                (
                    ApiParameter(
                        name=f"scope_{index}_name",
                        value=item.name,
                    ),
                    ApiParameter(
                        name=f"scope_{index}_value",
                        value=item.value,
                    ),
                )
            )

        return tuple(result)

    @staticmethod
    def _safe_error(
        message: str,
    ) -> tuple[ApiParameter, ...]:
        return (
            ApiParameter(
                name="pending",
                value=False,
            ),
            ApiParameter(
                name="pending_count",
                value=0,
            ),
            ApiParameter(
                name="error",
                value=message,
            ),
        )


def register_pending_approval_api_tool(
    registry: ApiToolRegistry,
    *,
    inbox: PendingApprovalInbox,
    states: PendingStateLookup,
    clock: Callable[[], datetime] = _utc_now,
) -> None:
    registry.register(
        ApiToolDefinition(
            action=API_PRIVILEGE_PENDING_READ,
            contextual_handler=PendingApprovalApiTool(
                inbox=inbox,
                states=states,
                clock=clock,
            ),
        )
    )
