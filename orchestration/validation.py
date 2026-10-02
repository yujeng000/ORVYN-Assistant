"""Fail-closed PHASE 13 provider result validation."""

from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol

from interfaces.orchestration import (
    OrchestrationResult,
    OrchestrationStatus,
    OrchestrationTask,
    ProviderIdentity,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ResultValidationCode(StrEnum):
    TASK_ID_MISMATCH = "task_id_mismatch"
    PROVIDER_MISMATCH = "provider_mismatch"
    ROLE_MISMATCH = "role_mismatch"
    TASK_EXPIRED = "task_expired"
    INVALID_STATUS = "invalid_status"
    INVALID_SCHEMA = "invalid_schema"
    INVALID_TIMESTAMP = "invalid_timestamp"


class ResultValidationError(RuntimeError):
    """Structured fail-closed validation failure."""

    def __init__(
        self,
        code: ResultValidationCode,
        message: str,
    ) -> None:
        super().__init__(message)
        self.code = code


class ResultValidator(Protocol):
    """Contract for validating one provider result."""

    def validate(
        self,
        *,
        task: OrchestrationTask,
        provider: ProviderIdentity,
        result: OrchestrationResult,
    ) -> None:
        ...


class StrictResultValidator:
    """Validate result identity and schema without trusting output text."""

    _TERMINAL_STATUSES = frozenset(
        {
            OrchestrationStatus.COMPLETED,
            OrchestrationStatus.FAILED,
            OrchestrationStatus.TIMEOUT,
            OrchestrationStatus.CANCELLED,
            OrchestrationStatus.REJECTED,
        }
    )

    _ERROR_STATUSES = frozenset(
        {
            OrchestrationStatus.FAILED,
            OrchestrationStatus.TIMEOUT,
            OrchestrationStatus.REJECTED,
        }
    )

    def __init__(
        self,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._clock = clock

    def validate(
        self,
        *,
        task: OrchestrationTask,
        provider: ProviderIdentity,
        result: OrchestrationResult,
    ) -> None:
        if result.task_id != task.task_id:
            raise ResultValidationError(
                ResultValidationCode.TASK_ID_MISMATCH,
                "Provider result task ID does not match routed task.",
            )

        if result.provider_id != provider.provider_id:
            raise ResultValidationError(
                ResultValidationCode.PROVIDER_MISMATCH,
                "Provider result identity does not match routed provider.",
            )

        if result.role is not task.role:
            raise ResultValidationError(
                ResultValidationCode.ROLE_MISMATCH,
                "Provider result role does not match expected task role.",
            )

        if result.status not in self._TERMINAL_STATUSES:
            raise ResultValidationError(
                ResultValidationCode.INVALID_STATUS,
                "Final provider result must use a terminal status.",
            )

        if result.created_at < task.created_at:
            raise ResultValidationError(
                ResultValidationCode.INVALID_TIMESTAMP,
                "Provider result predates task creation.",
            )

        if result.completed_at is None:
            raise ResultValidationError(
                ResultValidationCode.INVALID_SCHEMA,
                "Terminal provider result requires completed_at.",
            )

        if result.completed_at >= task.expires_at:
            raise ResultValidationError(
                ResultValidationCode.TASK_EXPIRED,
                "Provider result completed after task expiration.",
            )

        if (
            result.completed_at > self._clock()
            and self._clock() < task.expires_at
        ):
            raise ResultValidationError(
                ResultValidationCode.INVALID_TIMESTAMP,
                "Provider result completion time is in the future.",
            )

        if result.status is OrchestrationStatus.COMPLETED:
            if result.output is None or not result.output.strip():
                raise ResultValidationError(
                    ResultValidationCode.INVALID_SCHEMA,
                    "Completed result requires non-empty output.",
                )

            if result.error is not None:
                raise ResultValidationError(
                    ResultValidationCode.INVALID_SCHEMA,
                    "Completed result must not carry an error.",
                )

        if (
            result.status in self._ERROR_STATUSES
            and (
                result.error is None
                or not result.error.strip()
            )
        ):
            raise ResultValidationError(
                ResultValidationCode.INVALID_SCHEMA,
                "Failed result requires a structured error.",
            )

    def output_is_authority(
        self,
        result: OrchestrationResult,
    ) -> bool:
        """Provider text is never an authorization source."""

        _ = result
        return False
