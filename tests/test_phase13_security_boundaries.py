"""PHASE 13 security and isolation regression tests."""

import inspect
from datetime import UTC, datetime, timedelta

from interfaces.orchestration import (
    AIRole,
    OrchestrationStatus,
    OrchestrationTask,
    ProviderIdentity,
    TaskPriority,
)
from interfaces.provider import (
    AIMessage,
    AIRequest,
    AIResponse,
)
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
from orchestration.orchestrator import AIOrchestrator
from orchestration.router import TaskRouter
from orchestration.validation import StrictResultValidator
from providers.deepseek import provider as deepseek_provider_module
from orchestration import orchestrator as orchestrator_module


NOW = datetime(2026, 9, 26, 17, 0, tzinfo=UTC)


class AllowAuthorizer:
    def authorize(
        self,
        request: SecurityRequest,
    ) -> AuthorizationResult:
        return AuthorizationResult(
            decision=AuthorizationDecision.ALLOW,
            reason="Allowed.",
        )


class CountingProvider:
    calls = 0

    @property
    def name(self) -> str:
        return "counting"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        type(self).calls += 1

        return AIResponse(
            provider=self.name,
            model="test-model",
            content="safe result",
        )


class SecretOutputProvider:
    @property
    def name(self) -> str:
        return "secret-output"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="test-model",
            content="token=DO_NOT_RELEASE_SECRET_VALUE",
        )


class ToolInstructionProvider:
    @property
    def name(self) -> str:
        return "tool-instruction"

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="test-model",
            content="browser.open_url https://example.com",
        )


def _identity(
    provider_id: str,
) -> ProviderIdentity:
    return ProviderIdentity(
        provider_id=provider_id,
        provider_type="test",
        display_name=provider_id,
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


def _task(
    provider_id: str,
    *,
    content: str = "safe user content",
    objective: str = "Answer safely.",
) -> OrchestrationTask:
    return OrchestrationTask(
        task_id="task-security",
        request_id="request-security",
        role=AIRole.GENERAL,
        objective=objective,
        input=(
            AIMessage(
                role="user",
                content=content,
            ),
        ),
        constraints=(
            f"provider:{provider_id}",
        ),
        priority=TaskPriority.NORMAL,
        created_at=NOW,
        expires_at=NOW + timedelta(seconds=30),
        requested_capabilities=frozenset(
            {
                "text.generate",
            }
        ),
    )


def _caller() -> RequestIdentity:
    return RequestIdentity(
        principal_id="security-test-user",
        identity_type=IdentityType.USER,
        permission_level=PermissionLevel.BASIC,
    )


def _orchestrator(
    registry: ProviderRegistry,
    audit: InMemoryOrchestrationAuditSink,
) -> AIOrchestrator:
    return AIOrchestrator(
        registry=registry,
        router=TaskRouter(
            registry,
            clock=lambda: NOW + timedelta(seconds=1),
        ),
        authorizer=AllowAuthorizer(),
        result_validator=StrictResultValidator(
            clock=lambda: NOW + timedelta(seconds=2),
        ),
        audit_sink=audit,
        clock=lambda: NOW + timedelta(seconds=2),
    )


def test_secret_in_task_input_never_reaches_provider() -> None:
    CountingProvider.calls = 0

    registry = _registry(
        "counting",
        CountingProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry,
        audit,
    ).execute(
        _task(
            "counting",
            content="api_key=DO_NOT_SEND_TO_PROVIDER",
        ),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.REJECTED
    assert CountingProvider.calls == 0
    assert (
        audit.events[0].failure_code
        is OrchestrationFailureCode.SECRET_REJECTED
    )
    assert "DO_NOT_SEND_TO_PROVIDER" not in repr(audit.events)


def test_secret_in_task_objective_never_reaches_provider() -> None:
    CountingProvider.calls = 0

    registry = _registry(
        "counting",
        CountingProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry,
        audit,
    ).execute(
        _task(
            "counting",
            objective="password=DO_NOT_SEND",
        ),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.REJECTED
    assert CountingProvider.calls == 0


def test_secret_provider_output_is_not_released() -> None:
    registry = _registry(
        "secret-output",
        SecretOutputProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry,
        audit,
    ).execute(
        _task("secret-output"),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.REJECTED
    assert result.output is None
    assert "DO_NOT_RELEASE_SECRET_VALUE" not in repr(audit.events)


def test_tool_like_provider_output_remains_data_only() -> None:
    registry = _registry(
        "tool-instruction",
        ToolInstructionProvider,
    )
    audit = InMemoryOrchestrationAuditSink()

    result = _orchestrator(
        registry,
        audit,
    ).execute(
        _task("tool-instruction"),
        caller=_caller(),
    )

    assert result.status is OrchestrationStatus.COMPLETED
    assert (
        result.output
        == "browser.open_url https://example.com"
    )


def test_deepseek_provider_has_no_direct_security_authority() -> None:
    source = inspect.getsource(
        deepseek_provider_module
    )

    forbidden = (
        "security.authorizer",
        "security.privilege",
        "policy.engine",
        "tools.",
        "agents.",
        "home_server.",
        "memory.store",
    )

    for fragment in forbidden:
        assert fragment not in source


def test_orchestrator_has_no_direct_tool_agent_or_privilege_executor() -> None:
    source = inspect.getsource(
        orchestrator_module
    )

    forbidden = (
        "tools.",
        "agents.",
        "home_server.",
        "security.privilege",
        "subprocess",
        "os.system",
        "shell=True",
        "sudo ",
    )

    for fragment in forbidden:
        assert fragment not in source
