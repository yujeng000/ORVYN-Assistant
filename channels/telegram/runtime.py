"""Secure Telegram runtime composition for ORVYN-Assistant."""

import os
import stat
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from channels.base.audit import InMemoryChannelAuditSink
from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    ControllerStatus,
)
from channels.base.gateway import ChannelGateway
from channels.base.identity import ControllerRegistry
from channels.base.rate_limit import FixedWindowChannelRateLimiter
from channels.base.replay import MessageReplayGuard
from channels.base.safety import ChannelOutputFilter
from channels.base.sessions import RemoteSessionManager
from channels.telegram.adapter import TelegramChannel
from channels.telegram.config import TelegramBotConfig
from channels.telegram.polling import (
    TelegramBotApiUpdateSource,
    TelegramLongPoller,
)
from channels.telegram.transport import TelegramBotApiTransport
from config.provider_env import load_provider_env
from interfaces.master_ai import (
    MasterAIRequest,
    PlannedTask,
    PlanStepKind,
    TaskPlan,
)
from interfaces.orchestration import (
    AIRole,
    OrchestrationLimits,
    OrchestrationResult,
    OrchestrationTask,
)
from interfaces.security import PermissionLevel, RequestIdentity
from knowledge.models.registry import InMemoryModelRegistry
from master_ai.audit import InMemoryMasterAIAuditSink
from master_ai.execution import MasterAIStepExecutor
from master_ai.service import MasterAIService
from orchestration.audit import InMemoryOrchestrationAuditSink
from orchestration.orchestrator import AIOrchestrator
from orchestration.provider_composition import compose_ai_provider_layer
from orchestration.task_control import TaskTreeController
from orchestration.validation import StrictResultValidator
from policy.engine import RulePolicyEngine
from policy.rules import default_policy_rules
from providers.groq.runtime import load_groq_provider_registration
from providers.orvyn import (
    ORVYNInferenceRequest,
    ORVYNInferenceResult,
    ORVYNModelIdentity,
)
from security.approvals import InMemoryApprovalStore
from security.audit import InMemoryAuditSink
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker

_ALLOWED_ENV_KEYS = frozenset(
    {
        "TELEGRAM_BOT_TOKEN",
        "TELEGRAM_API_BASE_URL",
        "TELEGRAM_ALLOWED_USER_ID",
    }
)


def _load_telegram_env(path: Path) -> None:
    if not path.is_file():
        raise RuntimeError(
            "Telegram environment file is missing."
        )

    if path.is_symlink():
        raise RuntimeError(
            "Telegram environment file must not be a symlink."
        )

    mode = stat.S_IMODE(path.stat().st_mode)

    if mode & 0o077:
        raise RuntimeError(
            "Telegram environment file must be owner-only."
        )

    for raw in path.read_text(
        encoding="utf-8"
    ).splitlines():
        line = raw.strip()

        if (
            not line
            or line.startswith("#")
            or "=" not in line
        ):
            continue

        key, value = line.split("=", 1)

        if key not in _ALLOWED_ENV_KEYS:
            raise RuntimeError(
                f"Unsupported Telegram environment key: {key}"
            )

        os.environ[key] = value


class UnusedORVYNRuntime:
    @property
    def runtime_id(self) -> str:
        return "telegram-groq-runtime"

    def generate(
        self,
        request: ORVYNInferenceRequest,
    ) -> ORVYNInferenceResult:
        _ = request
        raise RuntimeError(
            "Local ORVYN runtime must not execute "
            "in Telegram Groq mode."
        )


class NotReadyORVYNProbe:
    def available(
        self,
        model: ORVYNModelIdentity,
    ) -> bool:
        _ = model
        return False


class UnusedArtifactVerifier:
    def verify(
        self,
        model: Any,
    ) -> Any:
        _ = model
        raise RuntimeError(
            "ORVYN artifact verification is not expected."
        )


class TelegramOrchestrationBoundary:
    """Type-safe fail-closed boundary around AIOrchestrator."""

    def __init__(
        self,
        orchestrator: AIOrchestrator,
    ) -> None:
        self._orchestrator = orchestrator

    def execute(
        self,
        task: OrchestrationTask,
        *,
        caller: object,
        approval_id: str | None = None,
    ) -> OrchestrationResult:
        if not isinstance(caller, RequestIdentity):
            raise TypeError(
                "Telegram orchestration requires RequestIdentity."
            )

        return self._orchestrator.execute(
            task,
            caller=caller,
            approval_id=approval_id,
        )


class TelegramChatPlanner:
    """Chat-only planner.

    Telegram cannot create tool, PC-agent, privilege,
    or approval steps through this runtime.
    """

    def plan(
        self,
        request: MasterAIRequest,
    ) -> TaskPlan:
        objective = (
            "You are ORVYN Assistant. "
            "Identify yourself as ORVYN Assistant. "
            "Answer in Indonesian unless the user requests "
            "another language. "
            "Do not claim to be the local ORVYN model. "
            "This Telegram runtime is chat-only; do not claim "
            "that an OS/tool action was actually executed.\n\n"
            f"User request:\n{request.text}"
        )

        return TaskPlan(
            plan_id=uuid4().hex,
            request_id=request.request_id,
            mode=request.mode,
            tasks=(
                PlannedTask(
                    task_id=uuid4().hex,
                    role=AIRole.GENERAL,
                    objective=objective,
                    kind=PlanStepKind.AI_TASK,
                    requested_capabilities=frozenset(
                        {"text.generate"}
                    ),
                    routing_constraints=(
                        "provider:groq",
                    ),
                ),
            ),
            created_at=request.created_at,
            expires_at=request.expires_at,
        )


@dataclass(frozen=True, slots=True)
class TelegramRuntime:
    channel: TelegramChannel
    poller: TelegramLongPoller
    gateway: ChannelGateway
    session_id: str
    allowed_sender_id: str


def build_telegram_runtime(
    project_root: Path,
) -> TelegramRuntime:
    project_root = project_root.resolve()

    _load_telegram_env(
        project_root / "env/channels/telegram.env"
    )

    token = os.getenv(
        "TELEGRAM_BOT_TOKEN",
        "",
    ).strip()

    allowed_sender_id = os.getenv(
        "TELEGRAM_ALLOWED_USER_ID",
        "",
    ).strip()

    if not token:
        raise RuntimeError(
            "TELEGRAM_BOT_TOKEN is not configured."
        )

    if (
        not allowed_sender_id
        or not allowed_sender_id.isdigit()
    ):
        raise RuntimeError(
            "TELEGRAM_ALLOWED_USER_ID is not configured."
        )

    load_provider_env(
        "groq",
        override=True,
    )

    telegram_config = TelegramBotConfig.from_env()

    composition = compose_ai_provider_layer(
        model_registry=InMemoryModelRegistry(),
        orvyn_runtime=UnusedORVYNRuntime(),
        orvyn_runtime_probe=NotReadyORVYNProbe(),
        orvyn_artifact_verifier=UnusedArtifactVerifier(),
        external_providers=(
            load_groq_provider_registration(),
        ),
    )

    security_authorizer = SecurityAuthorizer(
        RulePolicyEngine(
            default_policy_rules()
        ),
        StrictPermissionChecker(
            InMemoryApprovalStore()
        ),
        InMemoryAuditSink(),
    )

    orchestrator = AIOrchestrator(
        registry=composition.registry,
        router=composition.router,
        authorizer=security_authorizer,
        result_validator=StrictResultValidator(),
        audit_sink=InMemoryOrchestrationAuditSink(),
    )

    orchestration_boundary = TelegramOrchestrationBoundary(
        orchestrator
    )

    master_ai = MasterAIService(
        planner=TelegramChatPlanner(),
        orchestrator=orchestration_boundary,
        task_tree=TaskTreeController(
            OrchestrationLimits(
                max_concurrent_tasks=4,
                max_task_depth=2,
                max_child_tasks=4,
                task_timeout_seconds=120,
            )
        ),
        audit=InMemoryMasterAIAuditSink(),
        step_executor=MasterAIStepExecutor(
            orchestrator=orchestrator
        ),
    )

    controllers = ControllerRegistry()

    controller = AuthorizedController(
        controller_id="telegram-owner",
        channel=ChannelKind.TELEGRAM,
        external_sender_id=allowed_sender_id,
        status=ControllerStatus.AUTHORIZED,
        created_at=datetime.now(UTC),
        expires_at=None,
        permission_level=PermissionLevel.BASIC,
    )

    controllers.register(controller)

    sessions = RemoteSessionManager(
        controllers=controllers,
        lifetime=timedelta(hours=24),
    )

    session = sessions.open(controller)

    if session is None:
        raise RuntimeError(
            "Telegram controller session could not be opened."
        )

    gateway = ChannelGateway(
        channel=ChannelKind.TELEGRAM,
        controllers=controllers,
        sessions=sessions,
        replay=MessageReplayGuard(
            max_age=timedelta(minutes=5)
        ),
        rate_limiter=FixedWindowChannelRateLimiter(
            limit=30,
            window=timedelta(minutes=1),
        ),
        master_ai=master_ai,
        audit=InMemoryChannelAuditSink(),
        output_filter=ChannelOutputFilter(),
        max_message_chars=4000,
        request_ttl=timedelta(minutes=2),
    )

    channel = TelegramChannel(
        outbound=TelegramBotApiTransport(
            telegram_config
        )
    )

    poller = TelegramLongPoller(
        TelegramBotApiUpdateSource(
            telegram_config
        )
    )

    return TelegramRuntime(
        channel=channel,
        poller=poller,
        gateway=gateway,
        session_id=session.session_id,
        allowed_sender_id=allowed_sender_id,
    )
