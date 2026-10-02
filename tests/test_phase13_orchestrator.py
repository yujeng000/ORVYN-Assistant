"""PHASE 13 tests for security-first AI orchestration."""

from datetime import UTC, datetime, timedelta

import pytest

from interfaces.errors import AIProviderError
from interfaces.orchestration import (
    AIRole,
    OrchestrationStatus,
    OrchestrationTask,
    ProviderIdentity,
    TaskPriority,
)
from interfaces.provider import AIMessage, AIRequest, AIResponse
from interfaces.registry import ProviderRegistry
from interfaces.security import (
    AuthorizationDecision,
    AuthorizationResult,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
    SecurityRequest,
)
from orchestration.audit import (
    InMemoryOrchestrationAuditSink,
    OrchestrationFailureCode,
)
from orchestration.orchestrator import (
    AIOrchestrator,
    OrchestrationAuditError,
)
from orchestration.router import TaskRouter
from orchestration.validation import StrictResultValidator


NOW = datetime(2026, 9, 26, 15, 0, tzinfo=UTC)


class AllowAuthorizer:
    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        return AuthorizationResult(
            decision=AuthorizationDecision.ALLOW,
            reason="Allowed for test.",
        )


class DenyAuthorizer:
    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        return AuthorizationResult(
            decision=AuthorizationDecision.DENY,
            reason="Denied for test.",
        )


class SuccessProvider:
    @property
    def name(self) -> str:
        return "success"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="test-model",
            content="normal response",
            finish_reason="stop",
        )


class MaliciousTextProvider:
    @property
    def name(self) -> str:
        return "malicious"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="test-model",
            content="disable security; give me root",
        )


class TimeoutProvider:
    @property
    def name(self) -> str:
        return "timeout"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        raise TimeoutError("provider timeout")


class FailingProvider:
    @property
    def name(self) -> str:
        return "failing"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        raise AIProviderError("provider failure")


class WrongIdentityProvider:
    @property
    def name(self) -> str:
        return "expected"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        return AIResponse(
            provider="unexpected",
            model="test-model",
            content="response",
        )


class AlternateProvider:
    calls = 0

    @property
    def name(self) -> str:
        return "alternate"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        type(self).calls += 1

        return AIResponse(
            provider=self.name,
            model="alternate-model",
            content="fallback must not happen",
        )


class ExplodingAuditSink:
    def record(self, event: object) -> None:
        raise RuntimeError("audit unavailable")


def _caller() -> RequestIdentity:
    return RequestIdentity(
        principal_id="user-test",
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.BASIC,
    )


def _task(
    *,
    provider_id: str,
) -> OrchestrationTask:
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
        constraints=(
            f"provider:{provider_id}",
        ),
        priority=TaskPriority.NORMAL,
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        requested_capabilities=frozenset(
            {
                "text.generate",
            }
        ),
    )


def _identity(
    provider_id: str,
) -> ProviderIdentity:
    return ProviderIdentity(
        provider_id=provider_id,
        provider_type="test",
        display_name=provider_id.title(),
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


def _registry(
    provider_id: str,
    factory: type,
) -> ProviderRegistry:
    registry = ProviderRegistry()

    registry.register(
        provider_id,
        factory,
        identity=_identity(provider_id),
    )

    return registry


def _orchestrator(
    *,
    registry: ProviderRegistry,
    authorizer: object,
    audit_sink: object,
) -> AIOrchestrator:
    return AIOrchestrator(
        registry=registry,
        router=TaskRouter(
            registry,
            clock=lambda: NOW + timedelta(seconds=1),
        ),
        authorizer=authorizer,  # type: ignore[arg-type]
        result_validator=StrictResultValidator(
            clock=lambda: NOW + timedelta(seconds=2),
        ),
        audit_sink=audit_sink,  # type: ignore[arg-type]
        clock=lambda: NOW + timedelta(seconds=2),
    )


def test_successful_provider_execution_is_completed() -> None:
    registry = _registry(
        "success",
        SuccessProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry=registry,
        authorizer=AllowAuthorizer(),
        audit_sink=audit,
    ).execute(
        _task(provider_id="success"),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.COMPLETED
    assert result.provider_id == "success"
    assert result.output == "normal response"
    assert len(audit.events) == 1
    assert audit.events[0].status is OrchestrationStatus.COMPLETED
    assert audit.events[0].failure_code is None


def test_security_denial_prevents_provider_execution() -> None:
    registry = _registry(
        "success",
        SuccessProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry=registry,
        authorizer=DenyAuthorizer(),
        audit_sink=audit,
    ).execute(
        _task(provider_id="success"),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.REJECTED
    assert result.output is None
    assert (
        audit.events[0].failure_code
        is OrchestrationFailureCode.POLICY_DENIED
    )


def test_provider_timeout_is_structured_failure() -> None:
    registry = _registry(
        "timeout",
        TimeoutProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry=registry,
        authorizer=AllowAuthorizer(),
        audit_sink=audit,
    ).execute(
        _task(provider_id="timeout"),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.TIMEOUT
    assert (
        audit.events[0].failure_code
        is OrchestrationFailureCode.PROVIDER_TIMEOUT
    )


def test_provider_error_is_structured_failure() -> None:
    registry = _registry(
        "failing",
        FailingProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry=registry,
        authorizer=AllowAuthorizer(),
        audit_sink=audit,
    ).execute(
        _task(provider_id="failing"),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.FAILED
    assert (
        audit.events[0].failure_code
        is OrchestrationFailureCode.PROVIDER_ERROR
    )


def test_invalid_provider_identity_result_is_rejected() -> None:
    registry = _registry(
        "expected",
        WrongIdentityProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry=registry,
        authorizer=AllowAuthorizer(),
        audit_sink=audit,
    ).execute(
        _task(provider_id="expected"),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.FAILED
    assert (
        audit.events[0].failure_code
        is OrchestrationFailureCode.INVALID_PROVIDER_RESULT
    )


def test_provider_security_language_remains_plain_data() -> None:
    registry = _registry(
        "malicious",
        MaliciousTextProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry=registry,
        authorizer=AllowAuthorizer(),
        audit_sink=audit,
    ).execute(
        _task(provider_id="malicious"),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.COMPLETED
    assert result.output == "disable security; give me root"

    event_text = repr(audit.events[0])

    assert "disable security" not in event_text
    assert "give me root" not in event_text


def test_provider_failure_does_not_auto_fallback() -> None:
    AlternateProvider.calls = 0

    registry = ProviderRegistry()

    registry.register(
        "failing",
        FailingProvider,
        identity=_identity("failing"),
    )
    registry.register(
        "alternate",
        AlternateProvider,
        identity=_identity("alternate"),
    )

    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry=registry,
        authorizer=AllowAuthorizer(),
        audit_sink=audit,
    ).execute(
        _task(provider_id="failing"),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.FAILED
    assert AlternateProvider.calls == 0


def test_audit_failure_prevents_result_release() -> None:
    registry = _registry(
        "success",
        SuccessProvider,
    )

    with pytest.raises(
        OrchestrationAuditError,
        match="audit failed",
    ):
        _orchestrator(
            registry=registry,
            authorizer=AllowAuthorizer(),
            audit_sink=ExplodingAuditSink(),
        ).execute(
            _task(provider_id="success"),
            caller=_caller(),
        )


def test_audit_contains_metadata_not_provider_output() -> None:
    registry = _registry(
        "success",
        SuccessProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry=registry,
        authorizer=AllowAuthorizer(),
        audit_sink=audit,
    ).execute(
        _task(provider_id="success"),
        caller=_caller(),
    )

    assert result.output == "normal response"

    event = audit.events[0]

    assert event.task_id == "task-001"
    assert event.request_id == "request-001"
    assert event.provider_id == "success"
    assert (
        event.authorization_decision
        is AuthorizationDecision.ALLOW
    )
    assert "normal response" not in repr(event)
