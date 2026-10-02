"""PHASE 13 security-first AI orchestration flow."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol

from interfaces.errors import AIProviderError
from interfaces.orchestration import (
    OrchestrationResult,
    OrchestrationStatus,
    OrchestrationTask,
)
from interfaces.provider import AIRequest
from interfaces.registry import ProviderRegistry
from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
    RequestIdentity,
    SecurityRequest,
)
from orchestration.audit import (
    OrchestrationAuditEvent,
    OrchestrationAuditSink,
    OrchestrationFailureCode,
)
from memory.safety import BasicMemorySecretDetector
from orchestration.router import TaskRouter, TaskRoutingError
from orchestration.safety import (
    OrchestrationSecretError,
    OrchestrationSecretGuard,
)
from orchestration.validation import (
    ResultValidationCode,
    ResultValidationError,
    ResultValidator,
)
from policy.rules import AI_ORCHESTRATE


def _utc_now() -> datetime:
    return datetime.now(UTC)


class AuthorizationBoundary(Protocol):
    """Existing security authorization entry-point shape."""

    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        ...


class OrchestrationAuditError(RuntimeError):
    """Raised when orchestration audit cannot be recorded."""


class AIOrchestrator:
    """Coordinate one authorized task with one routed provider."""

    def __init__(
        self,
        *,
        registry: ProviderRegistry,
        router: TaskRouter,
        authorizer: AuthorizationBoundary,
        result_validator: ResultValidator,
        audit_sink: OrchestrationAuditSink,
        secret_guard: OrchestrationSecretGuard | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._registry = registry
        self._router = router
        self._authorizer = authorizer
        self._result_validator = result_validator
        self._audit_sink = audit_sink
        self._secret_guard = (
            secret_guard
            or OrchestrationSecretGuard(
                BasicMemorySecretDetector()
            )
        )
        self._clock = clock

    def execute(
        self,
        task: OrchestrationTask,
        *,
        caller: RequestIdentity,
        approval_id: str | None = None,
    ) -> OrchestrationResult:
        authorization = self._authorizer.authorize(
            SecurityRequest(
                request_id=task.request_id,
                identity=caller,
                action_name=AI_ORCHESTRATE,
                approval_id=approval_id,
            )
        )

        if not authorization.allowed:
            return self._finalize(
                task=task,
                result=self._failure_result(
                    task=task,
                    provider_id="unrouted",
                    status=OrchestrationStatus.REJECTED,
                    error="AI orchestration denied by security.",
                ),
                authorization=authorization,
                provider_id=None,
                failure_code=OrchestrationFailureCode.POLICY_DENIED,
            )

        try:
            self._secret_guard.validate_task(task)
        except OrchestrationSecretError:
            return self._finalize(
                task=task,
                result=self._failure_result(
                    task=task,
                    provider_id="unrouted",
                    status=OrchestrationStatus.REJECTED,
                    error="Task content rejected by secret safety.",
                ),
                authorization=authorization,
                provider_id=None,
                failure_code=OrchestrationFailureCode.SECRET_REJECTED,
            )

        try:
            decision = self._router.route(
                task,
                authorization,
            )
        except TaskRoutingError:
            return self._finalize(
                task=task,
                result=self._failure_result(
                    task=task,
                    provider_id="unrouted",
                    status=OrchestrationStatus.REJECTED,
                    error="No authorized provider route is available.",
                ),
                authorization=authorization,
                provider_id=None,
                failure_code=OrchestrationFailureCode.ROUTING_REJECTED,
            )

        provider_id = decision.provider.provider_id

        try:
            provider = self._registry.create(provider_id)
        except (KeyError, RuntimeError):
            return self._finalize(
                task=task,
                result=self._failure_result(
                    task=task,
                    provider_id=provider_id,
                    status=OrchestrationStatus.FAILED,
                    error="Routed provider is unavailable.",
                ),
                authorization=authorization,
                provider_id=provider_id,
                failure_code=(
                    OrchestrationFailureCode.PROVIDER_UNAVAILABLE
                ),
            )

        started_at = self._clock()

        try:
            response = provider.generate(
                AIRequest(
                    messages=task.input,
                )
            )
        except TimeoutError:
            return self._finalize(
                task=task,
                result=self._failure_result(
                    task=task,
                    provider_id=provider_id,
                    status=OrchestrationStatus.TIMEOUT,
                    error="Provider execution timed out.",
                    created_at=started_at,
                ),
                authorization=authorization,
                provider_id=provider_id,
                failure_code=OrchestrationFailureCode.PROVIDER_TIMEOUT,
            )
        except AIProviderError:
            return self._finalize(
                task=task,
                result=self._failure_result(
                    task=task,
                    provider_id=provider_id,
                    status=OrchestrationStatus.FAILED,
                    error="Provider execution failed.",
                    created_at=started_at,
                ),
                authorization=authorization,
                provider_id=provider_id,
                failure_code=OrchestrationFailureCode.PROVIDER_ERROR,
            )
        except Exception:
            return self._finalize(
                task=task,
                result=self._failure_result(
                    task=task,
                    provider_id=provider_id,
                    status=OrchestrationStatus.FAILED,
                    error="Provider execution failed.",
                    created_at=started_at,
                ),
                authorization=authorization,
                provider_id=provider_id,
                failure_code=OrchestrationFailureCode.PROVIDER_ERROR,
            )

        try:
            self._secret_guard.validate_output(
                response.content
            )
        except OrchestrationSecretError:
            return self._finalize(
                task=task,
                result=self._failure_result(
                    task=task,
                    provider_id=provider_id,
                    status=OrchestrationStatus.REJECTED,
                    error="Provider output rejected by secret safety.",
                    created_at=started_at,
                ),
                authorization=authorization,
                provider_id=provider_id,
                failure_code=OrchestrationFailureCode.SECRET_REJECTED,
            )

        metadata: list[tuple[str, str]] = [
            ("model", response.model),
        ]

        if response.finish_reason is not None:
            metadata.append(
                ("finish_reason", response.finish_reason)
            )

        result = OrchestrationResult(
            task_id=task.task_id,
            provider_id=response.provider,
            role=task.role,
            status=OrchestrationStatus.COMPLETED,
            output=response.content,
            error=None,
            created_at=started_at,
            completed_at=self._clock(),
            metadata=tuple(metadata),
        )

        try:
            self._result_validator.validate(
                task=task,
                provider=decision.provider,
                result=result,
            )
        except ResultValidationError as exc:
            status = (
                OrchestrationStatus.TIMEOUT
                if exc.code is ResultValidationCode.TASK_EXPIRED
                else OrchestrationStatus.FAILED
            )

            return self._finalize(
                task=task,
                result=self._failure_result(
                    task=task,
                    provider_id=provider_id,
                    status=status,
                    error="Provider result validation failed.",
                    created_at=started_at,
                ),
                authorization=authorization,
                provider_id=provider_id,
                failure_code=(
                    OrchestrationFailureCode.INVALID_PROVIDER_RESULT
                ),
            )

        return self._finalize(
            task=task,
            result=result,
            authorization=authorization,
            provider_id=provider_id,
            failure_code=None,
        )

    def _failure_result(
        self,
        *,
        task: OrchestrationTask,
        provider_id: str,
        status: OrchestrationStatus,
        error: str,
        created_at: datetime | None = None,
    ) -> OrchestrationResult:
        now = self._clock()

        return OrchestrationResult(
            task_id=task.task_id,
            provider_id=provider_id,
            role=task.role,
            status=status,
            output=None,
            error=error,
            created_at=created_at or now,
            completed_at=now,
        )

    def _finalize(
        self,
        *,
        task: OrchestrationTask,
        result: OrchestrationResult,
        authorization: AuthorizationResult,
        provider_id: str | None,
        failure_code: OrchestrationFailureCode | None,
    ) -> OrchestrationResult:
        event = OrchestrationAuditEvent(
            timestamp=self._clock(),
            task_id=task.task_id,
            request_id=task.request_id,
            provider_id=provider_id,
            role=task.role,
            parent_task_id=task.parent_task_id,
            child_task_id=(
                task.task_id
                if task.parent_task_id is not None
                else None
            ),
            status=result.status,
            authorization_decision=authorization.decision,
            failure_code=failure_code,
        )

        try:
            self._audit_sink.record(event)
        except Exception as exc:
            raise OrchestrationAuditError(
                "Orchestration audit failed; result not released."
            ) from exc

        return result
