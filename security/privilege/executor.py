"""Scoped privileged executor contract.

PHASE 10 deliberately contains no real sudo/root backend.
"""

from collections.abc import Callable
from typing import Protocol

from security.privilege.contracts import (
    PrivilegeRequest,
    PrivilegeResultItem,
)
from security.privilege.policy import (
    PrivilegeActionRegistry,
)


class PrivilegedExecutionError(Exception):
    """Controlled privileged execution failure."""


class PrivilegedExecutionCancelled(
    PrivilegedExecutionError
):
    """Execution cancelled at a safe cancellation point."""


class PrivilegedExecutor(Protocol):
    def execute(
        self,
        request: PrivilegeRequest,
        *,
        cancellation_requested: Callable[[], bool],
    ) -> tuple[PrivilegeResultItem, ...]:
        ...


class MockPrivilegedExecutor:
    """PHASE 10 proof-only executor; performs no OS action."""

    def __init__(
        self,
        actions: PrivilegeActionRegistry,
    ) -> None:
        self._actions = actions

    def execute(
        self,
        request: PrivilegeRequest,
        *,
        cancellation_requested: Callable[[], bool],
    ) -> tuple[PrivilegeResultItem, ...]:
        if cancellation_requested():
            raise PrivilegedExecutionCancelled(
                "privileged execution cancelled."
            )

        validation_error = self._actions.validate(request)

        if validation_error is not None:
            raise PrivilegedExecutionError(
                "privileged action validation failed."
            )

        return (
            PrivilegeResultItem(
                name="mode",
                value="mock",
            ),
            PrivilegeResultItem(
                name="executed",
                value=False,
            ),
            PrivilegeResultItem(
                name="tool_id",
                value=request.tool_id,
            ),
        )
