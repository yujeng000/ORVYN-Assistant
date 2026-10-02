"""Strict validation for releasable Master AI results."""

from enum import StrEnum
from typing import Protocol

from interfaces.master_ai import (
    MasterAIRequest,
    MasterAIResult,
    MasterAIStatus,
    TaskPlan,
)
from memory.contracts import MemoryPayload
from memory.safety import (
    BasicMemorySecretDetector,
    MemorySecretDetector,
)


class MasterAIResultValidationCode(StrEnum):
    REQUEST_ID_MISMATCH = "request_id_mismatch"
    PLAN_ID_MISMATCH = "plan_id_mismatch"
    INVALID_STATUS = "invalid_status"
    INVALID_TIMESTAMP = "invalid_timestamp"
    INVALID_SCHEMA = "invalid_schema"
    TASK_EXPIRED = "task_expired"
    SECRET_OUTPUT = "secret_output"


class MasterAIResultValidationError(RuntimeError):
    def __init__(
        self,
        code: MasterAIResultValidationCode,
        message: str,
    ) -> None:
        super().__init__(message)
        self.code = code


class MasterAIResultValidator(Protocol):
    def validate(
        self,
        *,
        request: MasterAIRequest,
        plan: TaskPlan | None,
        result: MasterAIResult,
    ) -> None:
        ...


class StrictMasterAIResultValidator:
    def __init__(
        self,
        detector: MemorySecretDetector | None = None,
    ) -> None:
        self._detector = (
            detector
            or BasicMemorySecretDetector()
        )

    def validate(
        self,
        *,
        request: MasterAIRequest,
        plan: TaskPlan | None,
        result: MasterAIResult,
    ) -> None:
        if result.request_id != request.request_id:
            raise MasterAIResultValidationError(
                MasterAIResultValidationCode.REQUEST_ID_MISMATCH,
                "Master AI request identity mismatch.",
            )

        expected_plan_id = (
            None
            if plan is None
            else plan.plan_id
        )

        if result.plan_id != expected_plan_id:
            raise MasterAIResultValidationError(
                MasterAIResultValidationCode.PLAN_ID_MISMATCH,
                "Master AI plan identity mismatch.",
            )

        releasable = {
            MasterAIStatus.WAITING_APPROVAL,
            MasterAIStatus.COMPLETED,
            MasterAIStatus.FAILED,
            MasterAIStatus.TIMEOUT,
            MasterAIStatus.CANCELLED,
            MasterAIStatus.REJECTED,
        }

        if result.status not in releasable:
            raise MasterAIResultValidationError(
                MasterAIResultValidationCode.INVALID_STATUS,
                "Non-terminal Master AI status cannot be released.",
            )

        if result.completed_at is None:
            raise MasterAIResultValidationError(
                MasterAIResultValidationCode.INVALID_TIMESTAMP,
                "Released Master AI result requires completed_at.",
            )

        if result.completed_at < request.created_at:
            raise MasterAIResultValidationError(
                MasterAIResultValidationCode.INVALID_TIMESTAMP,
                "Master AI completion predates request.",
            )

        if (
            result.status
            in {
                MasterAIStatus.COMPLETED,
                MasterAIStatus.WAITING_APPROVAL,
            }
            and result.completed_at >= request.expires_at
        ):
            raise MasterAIResultValidationError(
                MasterAIResultValidationCode.TASK_EXPIRED,
                "Successful Master AI result exceeded request lifetime.",
            )

        if (
            result.status
            in {
                MasterAIStatus.COMPLETED,
                MasterAIStatus.WAITING_APPROVAL,
            }
            and (
                result.text is None
                or not result.text.strip()
                or result.error is not None
            )
        ):
            raise MasterAIResultValidationError(
                MasterAIResultValidationCode.INVALID_SCHEMA,
                "Successful Master AI result schema is invalid.",
            )

        if (
            result.status
            in {
                MasterAIStatus.FAILED,
                MasterAIStatus.TIMEOUT,
                MasterAIStatus.CANCELLED,
                MasterAIStatus.REJECTED,
            }
            and (
                result.error is None
                or not result.error.strip()
            )
        ):
            raise MasterAIResultValidationError(
                MasterAIResultValidationCode.INVALID_SCHEMA,
                "Failed Master AI result requires error metadata.",
            )

        if result.text is not None:
            payload = MemoryPayload(
                content=result.text,
            )

            if self._detector.contains_secret(payload):
                raise MasterAIResultValidationError(
                    MasterAIResultValidationCode.SECRET_OUTPUT,
                    "Secret-bearing Master AI output cannot be released.",
                )
