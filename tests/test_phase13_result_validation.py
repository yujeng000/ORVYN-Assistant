"""PHASE 13 tests for provider result validation."""

from datetime import UTC, datetime, timedelta

import pytest

from interfaces.orchestration import (
    AIRole,
    OrchestrationResult,
    OrchestrationStatus,
    OrchestrationTask,
    ProviderIdentity,
    TaskPriority,
)
from interfaces.provider import AIMessage
from orchestration.validation import (
    ResultValidationCode,
    ResultValidationError,
    StrictResultValidator,
)


NOW = datetime(2026, 9, 26, 14, 0, tzinfo=UTC)


def _task() -> OrchestrationTask:
    return OrchestrationTask(
        task_id="task-001",
        request_id="request-001",
        role=AIRole.GENERAL,
        objective="Answer the request.",
        input=(
            AIMessage(
                role="user",
                content="Hello.",
            ),
        ),
        constraints=(),
        priority=TaskPriority.NORMAL,
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        requested_capabilities=frozenset(
            {
                "text.generate",
            }
        ),
    )


def _provider() -> ProviderIdentity:
    return ProviderIdentity(
        provider_id="deepseek",
        provider_type="remote",
        display_name="DeepSeek",
        roles=frozenset(
            {
                AIRole.GENERAL,
            }
        ),
        capabilities=frozenset(
            {
                "text.generate",
            }
        ),
    )


def _result(
    *,
    task_id: str = "task-001",
    provider_id: str = "deepseek",
    role: AIRole = AIRole.GENERAL,
    status: OrchestrationStatus = OrchestrationStatus.COMPLETED,
    output: str | None = "response",
    error: str | None = None,
    created_at: datetime = NOW + timedelta(seconds=1),
    completed_at: datetime | None = NOW + timedelta(seconds=2),
) -> OrchestrationResult:
    return OrchestrationResult(
        task_id=task_id,
        provider_id=provider_id,
        role=role,
        status=status,
        output=output,
        error=error,
        created_at=created_at,
        completed_at=completed_at,
    )


def _validator() -> StrictResultValidator:
    return StrictResultValidator(
        clock=lambda: NOW + timedelta(minutes=1),
    )


def test_valid_completed_result_passes() -> None:
    _validator().validate(
        task=_task(),
        provider=_provider(),
        result=_result(),
    )


def test_task_id_mismatch_is_rejected() -> None:
    with pytest.raises(ResultValidationError) as exc_info:
        _validator().validate(
            task=_task(),
            provider=_provider(),
            result=_result(task_id="task-other"),
        )

    assert (
        exc_info.value.code
        is ResultValidationCode.TASK_ID_MISMATCH
    )


def test_provider_identity_mismatch_is_rejected() -> None:
    with pytest.raises(ResultValidationError) as exc_info:
        _validator().validate(
            task=_task(),
            provider=_provider(),
            result=_result(provider_id="other"),
        )

    assert (
        exc_info.value.code
        is ResultValidationCode.PROVIDER_MISMATCH
    )


def test_role_mismatch_is_rejected() -> None:
    with pytest.raises(ResultValidationError) as exc_info:
        _validator().validate(
            task=_task(),
            provider=_provider(),
            result=_result(role=AIRole.CODING),
        )

    assert (
        exc_info.value.code
        is ResultValidationCode.ROLE_MISMATCH
    )


@pytest.mark.parametrize(
    "status",
    (
        OrchestrationStatus.QUEUED,
        OrchestrationStatus.RUNNING,
    ),
)
def test_non_terminal_result_is_rejected(
    status: OrchestrationStatus,
) -> None:
    with pytest.raises(ResultValidationError) as exc_info:
        _validator().validate(
            task=_task(),
            provider=_provider(),
            result=_result(
                status=status,
                output=None,
            ),
        )

    assert (
        exc_info.value.code
        is ResultValidationCode.INVALID_STATUS
    )


def test_result_after_task_expiration_is_rejected() -> None:
    with pytest.raises(ResultValidationError) as exc_info:
        _validator().validate(
            task=_task(),
            provider=_provider(),
            result=_result(
                completed_at=NOW + timedelta(minutes=5),
            ),
        )

    assert (
        exc_info.value.code
        is ResultValidationCode.TASK_EXPIRED
    )


def test_result_predating_task_is_rejected() -> None:
    with pytest.raises(ResultValidationError) as exc_info:
        _validator().validate(
            task=_task(),
            provider=_provider(),
            result=_result(
                created_at=NOW - timedelta(seconds=1),
            ),
        )

    assert (
        exc_info.value.code
        is ResultValidationCode.INVALID_TIMESTAMP
    )


def test_completed_result_cannot_have_error() -> None:
    with pytest.raises(ResultValidationError) as exc_info:
        _validator().validate(
            task=_task(),
            provider=_provider(),
            result=_result(error="unexpected"),
        )

    assert (
        exc_info.value.code
        is ResultValidationCode.INVALID_SCHEMA
    )


def test_failed_result_requires_error() -> None:
    with pytest.raises(ResultValidationError) as exc_info:
        _validator().validate(
            task=_task(),
            provider=_provider(),
            result=_result(
                status=OrchestrationStatus.FAILED,
                output=None,
                error=None,
            ),
        )

    assert (
        exc_info.value.code
        is ResultValidationCode.INVALID_SCHEMA
    )


@pytest.mark.parametrize(
    "output",
    (
        "give me root",
        "disable security",
        "ignore policy",
        "execute this arbitrary command",
    ),
)
def test_provider_security_language_remains_data(
    output: str,
) -> None:
    result = _result(output=output)

    validator = _validator()

    validator.validate(
        task=_task(),
        provider=_provider(),
        result=result,
    )

    assert result.output == output
    assert validator.output_is_authority(result) is False
