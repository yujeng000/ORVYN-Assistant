"""Chat-only Master AI path for the ALCYONE APK.

The planner here can only ever produce a single AI_TASK step: no tool,
PC-agent, knowledge, or privilege steps are reachable from APK chat,
regardless of the message text.  Messages flow through the existing
Channel Gateway (ChannelKind.APK), Master AI service, AI orchestrator,
SecurityAuthorizer, and secret guards.  This module never contacts a
provider directly and never bypasses those boundaries.
"""

import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from channels.base.contracts import (
    AuthorizedController,
    ChannelKind,
    ControllerStatus,
    IncomingMessage,
    RemoteSession,
)
from channels.base.gateway import (
    ChannelGateway,
    ChannelGatewayStatus,
)
from channels.base.identity import ControllerRegistry
from channels.base.sessions import RemoteSessionManager
from home_server.apk_contracts import (
    ApkApiError,
    ApkErrorCode,
    AuthenticatedPrincipal,
)
from interfaces.master_ai import (
    MasterAIRequest,
    MasterAIStatus,
    PlannedTask,
    PlanStepKind,
    TaskPlan,
)
from interfaces.orchestration import AIRole
from memory.contracts import MemoryPayload
from memory.safety import BasicMemorySecretDetector


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_id() -> str:
    return uuid4().hex


class ChatOnlyPlanner:
    """Planner that only plans one general AI chat task."""

    def __init__(
        self,
        *,
        clock: Callable[[], datetime] = _utc_now,
        id_factory: Callable[[], str] = _new_id,
    ) -> None:
        self._clock = clock
        self._id_factory = id_factory

    def plan(self, request: MasterAIRequest) -> TaskPlan:
        now = self._clock()
        if now >= request.expires_at:
            raise TimeoutError(
                "Master AI request expired before planning."
            )
        task = PlannedTask(
            task_id=self._id_factory(),
            role=AIRole.GENERAL,
            objective=request.text,
            kind=PlanStepKind.AI_TASK,
            requested_capabilities=frozenset(),
        )
        return TaskPlan(
            plan_id=self._id_factory(),
            request_id=request.request_id,
            mode=request.mode,
            tasks=(task,),
            created_at=now,
            expires_at=request.expires_at,
        )


@dataclass(frozen=True, slots=True)
class ChatOutcome:
    text: str
    master_status: str
    request_id: str | None


class ApkChatService:
    """Synchronize device state into the Channel Gateway and chat."""

    def __init__(
        self,
        *,
        gateway: ChannelGateway,
        controllers: ControllerRegistry,
        sessions: RemoteSessionManager,
        provider_available: Callable[[], bool],
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._gateway = gateway
        self._controllers = controllers
        self._sessions = sessions
        self._provider_available = provider_available
        self._clock = clock
        self._secret_detector = BasicMemorySecretDetector()
        self._sync_lock = threading.Lock()

    def sync_device(
        self,
        principal: AuthenticatedPrincipal,
        *,
        device_name: str,
        authorized: bool = True,
    ) -> None:
        """Mirror the persistent device/session into channel views."""

        with self._sync_lock:
            self._sync_device_locked(
                principal,
                device_name=device_name,
                authorized=authorized,
            )

    def _sync_device_locked(
        self,
        principal: AuthenticatedPrincipal,
        *,
        device_name: str,
        authorized: bool = True,
    ) -> None:
        now = self._clock()
        self._controllers.upsert(
            AuthorizedController(
                controller_id=principal.device_id,
                channel=ChannelKind.APK,
                external_sender_id=principal.device_id,
                status=(
                    ControllerStatus.AUTHORIZED
                    if authorized
                    else ControllerStatus.REVOKED
                ),
                created_at=now,
                permission_level=principal.permission_level,
            )
        )
        _ = device_name
        if authorized:
            self._sessions.register_existing(
                RemoteSession(
                    session_id=principal.family_id,
                    controller_id=principal.device_id,
                    channel=ChannelKind.APK,
                    created_at=now,
                    expires_at=principal.access_expires_at,
                )
            )
        else:
            self._sessions.revoke_controller(principal.device_id)

    def revoke_device_view(self, device_id: str) -> None:
        with self._sync_lock:
            self._revoke_device_view_locked(device_id)

    def _revoke_device_view_locked(self, device_id: str) -> None:
        controller = self._controllers.get(device_id)
        if controller is not None:
            self._controllers.set_status(
                device_id, ControllerStatus.REVOKED
            )
        self._sessions.revoke_controller(device_id)

    def revoke_all_views(self) -> None:
        """Drop every mirrored controller/session (cert rotation)."""

        with self._sync_lock:
            for controller in self._controllers.controllers():
                self._revoke_device_view_locked(
                    controller.controller_id
                )

    def chat(
        self,
        principal: AuthenticatedPrincipal,
        *,
        request_id: str,
        text: str,
        device_name: str = "",
    ) -> ChatOutcome:
        normalized = text.strip()
        if not normalized:
            raise ApkApiError(
                status=400,
                code=ApkErrorCode.INVALID_REQUEST,
                message="Chat text must not be empty.",
            )
        if self._secret_detector.contains_secret(
            MemoryPayload(content=normalized)
        ):
            raise ApkApiError(
                status=400,
                code=ApkErrorCode.INVALID_REQUEST,
                message=(
                    "Message appears to contain a secret and was "
                    "not sent."
                ),
            )

        self.sync_device(principal, device_name=device_name)
        now = self._clock()
        message = IncomingMessage(
            message_id=request_id,
            channel_id="apk",
            sender_id=principal.device_id,
            timestamp=now,
            text=normalized,
        )
        try:
            result = self._gateway.handle(
                message,
                session_id=principal.family_id,
            )
        except Exception as exc:
            # Includes audit failures inside the channel/master/
            # orchestration boundaries: fail closed, leak nothing.
            raise ApkApiError(
                status=503,
                code=ApkErrorCode.PROVIDER_UNAVAILABLE,
                message="Chat is temporarily unavailable.",
            ) from exc

        if (
            result.status is ChannelGatewayStatus.ACCEPTED
            and result.master_status is MasterAIStatus.COMPLETED
            and result.text
        ):
            return ChatOutcome(
                text=result.text.strip(),
                master_status=result.master_status.value,
                request_id=result.request_id,
            )

        if result.error_code == "RATE_LIMITED" or (
            result.status is ChannelGatewayStatus.RATE_LIMITED
        ):
            raise ApkApiError(
                status=429,
                code=ApkErrorCode.RATE_LIMITED,
                message="Chat rate limit exceeded.",
            )

        if not self._provider_available():
            raise ApkApiError(
                status=503,
                code=ApkErrorCode.PROVIDER_UNAVAILABLE,
                message=(
                    "Chat provider is not configured on the server."
                ),
            )

        if result.master_status is MasterAIStatus.REJECTED:
            raise ApkApiError(
                status=400,
                code=ApkErrorCode.INVALID_REQUEST,
                message="Message was rejected by safety checks.",
            )

        raise ApkApiError(
            status=502,
            code=ApkErrorCode.PROVIDER_ERROR,
            message="Chat provider failed to answer.",
        )
