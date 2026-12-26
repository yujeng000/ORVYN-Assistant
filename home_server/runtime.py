"""Composition root for the ALCYONE APK backend server.

Wires the persistent store, device auth, Controller API gateway,
Channel Gateway (ChannelKind.APK), chat-only Master AI, AI
orchestrator, SecurityAuthorizer, and the privilege approval broker
into one fail-closed server.  No OS/root executor is enabled: the
privilege executor composed here always refuses, and approval
decisions never trigger execution in this subphase.

Approval requests/bindings/inbox state persist in the store and
survive restart (including requests created by a separate local
CLI process).  The only producer is the explicit local producer
below: a fixed action/actor registry, requests created on the
owner's host (never by the APK), decided via the APK, and never
executed on the OS in this subphase.
"""

import fcntl
import json
import os
import stat
import threading
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hmac import compare_digest
from pathlib import Path
from uuid import uuid4

from agents.capabilities import CapabilityRisk
from channels.base.audit import ChannelAuditEvent
from channels.base.contracts import ChannelKind
from channels.base.gateway import ChannelGateway
from channels.base.identity import ControllerRegistry
from channels.base.rate_limit import FixedWindowChannelRateLimiter
from channels.base.replay import MessageReplayGuard
from channels.base.safety import ChannelOutputFilter
from channels.base.sessions import RemoteSessionManager
from config.provider_env import provider_env_path
from controller_api.audit import ApiAuditEvent
from controller_api.auth import ClientRecord
from controller_api.gateway import ControllerApiGateway
from controller_api.policy import default_api_policy_rules
from controller_api.rate_limit import (
    FixedWindowRateLimiter,
    RateLimitConfig,
)
from controller_api.tools import ApiToolRegistry
from home_server.apk_api import ApkApi
from home_server.apk_auth import ApkAuthService, AuthConfig
from home_server.apk_chat import ApkChatService, ChatOnlyPlanner
from home_server.apk_contracts import (
    PROTOCOL_VERSION,
    SERVER_VERSION,
    ApkApiError,
    ApkErrorCode,
    ApprovalDecisionKind,
    AuthenticatedPrincipal,
    FreshPresence,
)
from home_server.apk_store import (
    ApkStore,
    ApkStoreError,
    ApprovalDecisionRecord,
    prepare_data_directory,
)
from home_server.certificates import (
    CertificateError,
    CertificateInfo,
    ensure_certificate,
    load_certificate,
    validate_certificate_covers_bind,
)
from home_server.http_server import ApkHttpsServer, validate_bind_host
from interfaces.orchestration import (
    OrchestrationLimits,
    OrchestrationResult,
    OrchestrationTask,
    ProviderStatus,
)
from interfaces.registry import ProviderRegistration, ProviderRegistry
from interfaces.security import (
    ActionCategory,
    AuditEvent,
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from master_ai.audit import MasterAIAuditEvent
from master_ai.conversation import ConversationContextStore
from master_ai.safety import MasterAIRequestGuard
from master_ai.service import MasterAIService
from orchestration.audit import OrchestrationAuditEvent
from orchestration.orchestrator import AIOrchestrator
from orchestration.router import TaskRouter
from orchestration.task_control import TaskTreeController
from orchestration.validation import StrictResultValidator
from policy.engine import RulePolicyEngine
from policy.rules import PolicyRule, default_policy_rules
from security.approvals import InMemoryApprovalStore
from security.authorizer import SecurityAuthorizer
from security.permissions import StrictPermissionChecker
from security.privilege.approval import (
    PrivilegeApprovalManager,
    PrivilegeApprovalRecord,
)
from security.privilege.audit import PrivilegeAuditEvent
from security.privilege.broker import PrivilegeBroker
from security.privilege.contracts import (
    ApprovalCommand,
    ApprovalDecision,
    ApprovalStatus,
    PrivilegeLevel,
    PrivilegeRequest,
    PrivilegeResultItem,
    PrivilegeScopeItem,
    PrivilegeStatus,
    privilege_request_fingerprint,
)
from security.privilege.executor import PrivilegedExecutionError
from security.privilege.notifier import InMemoryApprovalInbox
from security.privilege.policy import (
    PrivilegeActionDefinition,
    PrivilegeActionRegistry,
    PrivilegeActorRegistry,
)
from security.privilege.replay import PrivilegeReplayStore
from security.privilege.state import (
    PrivilegeStateRecord,
    PrivilegeStateStore,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_id() -> str:
    return uuid4().hex


@dataclass(frozen=True, slots=True)
class ServerSettings:
    """Owner-only local settings persisted in the data directory."""

    bind_host: str = "127.0.0.1"
    port: int = 8443
    provider_mode: str = "auto"  # auto | none | groq

    def __post_init__(self) -> None:
        # Canonicalize (e.g. expanded IPv6 -> compressed) so
        # settings, SAN comparison, and pairing offers agree.
        object.__setattr__(
            self, "bind_host", validate_bind_host(self.bind_host)
        )
        if not 1 <= self.port <= 65_535:
            raise ValueError("port must be between 1 and 65535.")
        if self.provider_mode not in ("auto", "none", "groq"):
            raise ValueError("provider_mode must be auto, none, or groq.")

    @classmethod
    def load(cls, data_dir: Path) -> "ServerSettings":
        path = data_dir / "server.json"
        if path.is_symlink():
            raise ValueError("server settings must not be a symlink.")
        if not path.is_file():
            return cls()
        if path.stat().st_size > 65_536:
            raise ValueError("server settings are invalid.")
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or set(raw) - {
            "bind_host",
            "port",
            "provider_mode",
        }:
            raise ValueError("server settings are invalid.")
        bind_host = raw.get("bind_host", "127.0.0.1")
        port = raw.get("port", 8443)
        provider_mode = raw.get("provider_mode", "auto")
        if (
            not isinstance(bind_host, str)
            or not isinstance(port, int)
            or isinstance(port, bool)
            or not isinstance(provider_mode, str)
        ):
            raise ValueError("server settings are invalid.")
        return cls(
            bind_host=bind_host,
            port=port,
            provider_mode=provider_mode,
        )

    def save(self, data_dir: Path) -> Path:
        try:
            prepare_data_directory(data_dir)
        except ApkStoreError as exc:
            raise ValueError(str(exc)) from exc
        path = data_dir / "server.json"
        if path.is_symlink():
            raise ValueError("server settings must not be a symlink.")
        tmp = data_dir / ".server.json.tmp"
        if tmp.is_symlink() or tmp.exists():
            tmp.unlink()
        payload = (
            json.dumps(
                {
                    "bind_host": self.bind_host,
                    "port": self.port,
                    "provider_mode": self.provider_mode,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        ).encode()
        fd = os.open(
            tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
        return path


def settings_file_ok(data_dir: Path) -> bool:
    """True when server.json exists, parses, and is owner-only."""

    path = data_dir / "server.json"
    if path.is_symlink() or not path.is_file():
        return False
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        return False
    try:
        ServerSettings.load(data_dir)
    except (ValueError, OSError):
        return False
    return True


class ServerLockError(RuntimeError):
    """Raised when another server process holds the data dir."""


class ServerInstanceLock:
    """Single-instance flock for ``run`` (and setup rotation)."""

    def __init__(self, data_dir: Path) -> None:
        self._data_dir = data_dir
        self._fd: int | None = None

    def acquire(self) -> "ServerInstanceLock":
        try:
            prepare_data_directory(self._data_dir)
        except ApkStoreError as exc:
            raise ServerLockError(str(exc)) from exc
        path = self._data_dir / "server.lock"
        fd = os.open(
            path,
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise ServerLockError(
                "another ALCYONE server process is already using "
                "this data directory; stop it first."
            ) from None
        os.fchmod(fd, 0o600)
        self._fd = fd
        return self

    def release(self) -> None:
        if self._fd is not None:
            with suppress(OSError):
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = None

    def __enter__(self) -> "ServerInstanceLock":
        return self.acquire()

    def __exit__(self, *exc: object) -> None:
        self.release()


class _StoreAuditAdapter:
    """Adapt existing metadata audit sinks to the persistent store.

    Audit failures propagate so authorizer/orchestrator/master
    boundaries fail closed instead of releasing unaudited results.
    """

    def __init__(self, store: ApkStore) -> None:
        self._store = store

    def record(self, event: object) -> None:
        if isinstance(event, AuditEvent):
            self._store.append_audit(
                event_type="security_authorization",
                actor_id=event.principal_id,
                request_id=event.request_id,
                details={
                    "action": event.action_name,
                    "decision": event.decision.value,
                },
            )
        elif isinstance(event, ApiAuditEvent):
            device_id = (
                event.client_id.removeprefix("apk-device:")
                if event.client_id
                else None
            )
            self._store.append_audit(
                event_type=f"api_{event.event_type.value}",
                actor_id=(
                    f"apk-device:{device_id}" if device_id else None
                ),
                device_id=device_id,
                request_id=event.request_id,
                details={"action": event.action or ""},
            )
        elif isinstance(event, ChannelAuditEvent):
            self._store.append_audit(
                event_type=f"channel_{event.event_type.value}",
                actor_id=(
                    event.controller_id
                    if (
                        event.controller_id
                        and event.controller_id.startswith(
                            "apk-device:"
                        )
                    )
                    else (
                        f"apk-device:{event.controller_id}"
                        if event.controller_id
                        else None
                    )
                ),
                device_id=(
                    event.controller_id.removeprefix("apk-device:")
                    if event.controller_id
                    else None
                ),
                request_id=event.request_id,
                details={
                    "channel": event.channel.value,
                    "reason_code": event.reason_code or "",
                },
            )
        elif isinstance(event, MasterAIAuditEvent):
            self._store.append_audit(
                event_type=f"master_ai_{event.event_type.value}",
                actor_id=(
                    event.controller_id
                    if (
                        event.controller_id
                        and event.controller_id.startswith(
                            "apk-device:"
                        )
                    )
                    else (
                        f"apk-device:{event.controller_id}"
                        if event.controller_id
                        else None
                    )
                ),
                device_id=(
                    event.controller_id.removeprefix("apk-device:")
                    if event.controller_id
                    else None
                ),
                request_id=event.request_id,
                details={
                    "status": event.status.value,
                    "error_code": event.error_code or "",
                },
            )
        elif isinstance(event, OrchestrationAuditEvent):
            self._store.append_audit(
                event_type="orchestration_result",
                request_id=event.request_id,
                details={
                    "status": event.status.value,
                    "provider_id": event.provider_id or "",
                    "failure_code": (
                        event.failure_code.value
                        if event.failure_code
                        else ""
                    ),
                },
            )
        elif isinstance(event, PrivilegeAuditEvent):
            self._store.append_audit(
                event_type=f"privilege_{event.event_type.value}",
                actor_id=event.actor_id,
                request_id=event.request_id,
                details={
                    "tool_id": event.tool_id,
                    "capability": event.capability,
                },
            )
        else:
            raise TypeError("unsupported audit event type.")


class _ApkSessionValidator:
    """Gateway session validation backed by verified access tokens.

    The gateway session_id is the access-token hash, which cannot
    itself be presented as a bearer token to authenticate.
    """

    def __init__(self, auth: ApkAuthService) -> None:
        self._auth = auth

    def validate(
        self,
        *,
        session_id: str,
        client_id: str,
    ) -> ClientRecord | None:
        principal = self._auth.authenticate_token_hash(session_id)
        if principal is None or principal.device_id != client_id:
            return None
        return ClientRecord(
            client_id=principal.device_id,
            credential_id=principal.family_id,
            permission_level=principal.permission_level,
        )


class _StoreReplayGuard:
    def __init__(
        self,
        store: ApkStore,
        clock: Callable[[], datetime],
    ) -> None:
        self._store = store
        self._clock = clock

    def claim(
        self,
        *,
        client_id: str,
        request_id: str,
        action: str,
    ) -> bool:
        return self._store.claim_request_replay(
            device_id=client_id,
            request_id=request_id,
            action=action,
            now=self._clock(),
        )


class _OrchestratorAdapter:
    """Adapt AIOrchestrator to the Master AI boundary shape."""

    def __init__(self, orchestrator: AIOrchestrator) -> None:
        self._orchestrator = orchestrator

    def execute(
        self,
        task: OrchestrationTask,
        *,
        caller: object,
        approval_id: str | None = None,
    ) -> OrchestrationResult:
        if not isinstance(caller, RequestIdentity):
            raise TypeError("caller identity is required.")
        return self._orchestrator.execute(
            task,
            caller=caller,
            approval_id=approval_id,
        )


class DisabledPrivilegedExecutor:
    """Fail-closed executor: OS/root execution is not enabled."""

    def execute(
        self,
        request: PrivilegeRequest,
        *,
        cancellation_requested: Callable[[], bool],
    ) -> tuple[PrivilegeResultItem, ...]:
        _ = request, cancellation_requested
        raise PrivilegedExecutionError(
            "OS privileged execution is not enabled in this subphase."
        )



# -- persistent approval state/inbox/bindings + local producer ---------

LOCAL_APPROVAL_ACTOR = "local-approval-producer"
LOCAL_APPROVAL_TOOL_ID = "local.system.maintenance"
LOCAL_APPROVAL_CAPABILITY = "local.system.maintenance.request"
LOCAL_APPROVAL_TARGET = "local-server"


def _serialize_privilege_request(
    request: PrivilegeRequest,
) -> str:
    return json.dumps(
        {
            "protocol_version": request.protocol_version,
            "request_id": request.request_id,
            "agent_id": request.agent_id,
            "controller_id": request.controller_id,
            "tool_id": request.tool_id,
            "requested_capability": request.requested_capability,
            "risk_level": request.risk_level.value,
            "privilege_level": request.privilege_level.value,
            "reason": request.reason,
            "target": request.target,
            "action_description": request.action_description,
            "scope": [
                {"name": item.name, "value": item.value}
                for item in request.scope
            ],
            "created_at": request.created_at.isoformat(),
            "expires_at": request.expires_at.isoformat(),
            "approval_required": request.approval_required,
        },
        separators=(",", ":"),
        sort_keys=True,
    )


def _deserialize_privilege_request(
    payload: str,
) -> PrivilegeRequest:
    data = json.loads(payload)
    return PrivilegeRequest(
        protocol_version=str(data["protocol_version"]),
        request_id=str(data["request_id"]),
        agent_id=str(data["agent_id"]),
        controller_id=str(data["controller_id"]),
        tool_id=str(data["tool_id"]),
        requested_capability=str(data["requested_capability"]),
        risk_level=CapabilityRisk(str(data["risk_level"])),
        privilege_level=PrivilegeLevel(
            str(data["privilege_level"])
        ),
        reason=str(data["reason"]),
        target=str(data["target"]),
        action_description=str(data["action_description"]),
        scope=tuple(
            PrivilegeScopeItem(
                name=str(item["name"]), value=item["value"]
            )
            for item in data["scope"]
        ),
        created_at=datetime.fromisoformat(str(data["created_at"])),
        expires_at=datetime.fromisoformat(str(data["expires_at"])),
        approval_required=bool(data["approval_required"]),
    )


class PersistentPrivilegeStateStore(PrivilegeStateStore):
    """PrivilegeStateStore mirrored into the persistent store.

    The database row (request binding + status) is authoritative
    across restarts and processes; the in-memory records are a
    synchronized view refreshed by ``sync_from_store``.
    """

    def __init__(
        self,
        store: ApkStore,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        super().__init__()
        self._store = store
        self._clock = clock

    def create(
        self,
        request: PrivilegeRequest,
        *,
        now: datetime,
    ) -> PrivilegeStateRecord:
        record = super().create(request, now=now)
        try:
            self._store.upsert_approval_request(
                request_id=request.request_id,
                fingerprint=record.request_fingerprint,
                request_json=_serialize_privilege_request(request),
                status=record.status.value,
                origin=request.controller_id,
                created_at=request.created_at,
                expires_at=request.expires_at,
                now=now,
            )
        except BaseException:
            self._records.pop(request.request_id, None)
            raise
        return record

    def transition(
        self,
        request_id: str,
        status: PrivilegeStatus,
        *,
        now: datetime,
    ) -> PrivilegeStateRecord:
        record = super().transition(request_id, status, now=now)
        self._store.set_approval_request_status(
            request_id, status.value, now=now
        )
        return record

    def sync_from_store(self) -> None:
        """Reload records from the database (restart/multi-process).

        Fingerprints are recomputed and must match the stored
        binding; a mismatch fails closed.  Expired pending/approved
        requests are marked expired persistently.
        """

        now = self._clock()
        records: dict[str, PrivilegeStateRecord] = {}
        expired_ids: list[str] = []
        for row in self._store.list_approval_requests():
            request = _deserialize_privilege_request(
                row.request_json
            )
            computed = privilege_request_fingerprint(request)
            if not compare_digest(computed, row.fingerprint):
                raise ApkApiError(
                    status=500,
                    code=ApkErrorCode.INTERNAL_ERROR,
                    message="Approval integrity check failed.",
                )
            status = PrivilegeStatus(row.status)
            if status in (
                PrivilegeStatus.PENDING,
                PrivilegeStatus.APPROVED,
            ) and request.expires_at <= now:
                status = PrivilegeStatus.EXPIRED
                expired_ids.append(row.request_id)
            records[row.request_id] = PrivilegeStateRecord(
                request=request,
                request_fingerprint=row.fingerprint,
                status=status,
                updated_at=row.updated_at,
            )
        # One write transaction for all expirations, however many
        # requests a status/list sync finds stale.
        self._store.expire_approval_requests(expired_ids, now=now)
        self._records = records


class PersistentApprovalInbox(InMemoryApprovalInbox):
    """Inbox view backed by persistent approval request rows."""

    def __init__(self, store: ApkStore) -> None:
        super().__init__()
        self._store = store

    def notify_pending(self, request: PrivilegeRequest) -> None:
        super().notify_pending(request)
        # The state store already persisted the row; ensure it
        # exists even if notify is called standalone.
        if self._store.get_approval_request(
            request.request_id
        ) is None:
            self._store.upsert_approval_request(
                request_id=request.request_id,
                fingerprint=privilege_request_fingerprint(request),
                request_json=_serialize_privilege_request(request),
                status=PrivilegeStatus.PENDING.value,
                origin=request.controller_id,
                created_at=request.created_at,
                expires_at=request.expires_at,
                now=request.created_at,
            )

    def sync_from_store(self) -> None:
        self._requests = {
            row.request_id: _deserialize_privilege_request(
                row.request_json
            )
            for row in self._store.list_approval_requests()
            if row.status
            in (
                PrivilegeStatus.PENDING.value,
                PrivilegeStatus.APPROVED.value,
            )
        }


class PersistentApprovalManager(PrivilegeApprovalManager):
    """Approval bindings mirrored into the persistent store."""

    def __init__(
        self,
        *,
        store: ApkStore,
        states: PrivilegeStateStore,
        clock: Callable[[], datetime] = _utc_now,
        id_factory: Callable[[], str],
    ) -> None:
        super().__init__(
            states=states, clock=clock, id_factory=id_factory
        )
        self._store = store

    def _persist(self, record: PrivilegeApprovalRecord) -> None:
        self._store.upsert_approval_binding(
            approval_id=record.approval_id,
            request_id=record.request_id,
            fingerprint=record.request_fingerprint,
            approver_id=record.approver_id,
            capability=record.capability,
            target=record.target,
            decision=record.decision.value,
            status=record.status.value,
            created_at=record.created_at,
            expires_at=record.expires_at,
            consumed_at=record.consumed_at,
        )

    def apply(self, **kwargs: object) -> PrivilegeApprovalRecord:
        record = super().apply(**kwargs)  # type: ignore[arg-type]
        self._persist(record)
        return record

    def revoke(self, *args: object, **kwargs: object) -> PrivilegeApprovalRecord:
        record = super().revoke(*args, **kwargs)  # type: ignore[arg-type]
        self._persist(record)
        return record

    def consume(self, approval_id: str) -> PrivilegeApprovalRecord:
        record = super().consume(approval_id)
        self._persist(record)
        return record

    def sync_from_store(self) -> None:
        records: dict[str, PrivilegeApprovalRecord] = {}
        by_request: dict[str, str] = {}
        for row in self._store.list_approval_bindings():
            record = PrivilegeApprovalRecord(
                approval_id=row.approval_id,
                request_id=row.request_id,
                request_fingerprint=row.fingerprint,
                approver_id=row.approver_id,
                capability=row.capability,
                target=row.target,
                decision=ApprovalDecision(row.decision),
                status=ApprovalStatus(row.status),
                created_at=row.created_at,
                expires_at=row.expires_at,
                consumed_at=row.consumed_at,
            )
            records[record.approval_id] = record
            by_request[record.request_id] = record.approval_id
        self._records = records
        self._by_request = by_request


class LocalApprovalProducer:
    """The only approval-request producer in this subphase.

    Requests are created locally on the owner's host (CLI/runtime),
    never by the APK and never by chat.  The action and actor are
    fixed registry entries; the broker validates, authorizes,
    audits, and persists the pending request.  Deciding it never
    executes anything on the OS (executor stays disabled), and the
    response says so honestly.
    """

    def __init__(
        self,
        *,
        broker: PrivilegeBroker,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._broker = broker
        self._clock = clock

    def create_request(
        self,
        *,
        reason: str,
        action_description: str,
        ttl: timedelta = timedelta(minutes=10),
    ) -> dict[str, object]:
        reason = reason.strip()
        action_description = action_description.strip()
        if not reason or len(reason) > 500:
            raise ValueError("reason must be 1-500 characters.")
        if not action_description or len(action_description) > 1000:
            raise ValueError(
                "action_description must be 1-1000 characters."
            )
        if not timedelta(minutes=1) <= ttl <= timedelta(hours=1):
            raise ValueError("approval ttl must be 1-60 minutes.")
        now = self._clock()
        request = PrivilegeRequest(
            protocol_version=PROTOCOL_VERSION,
            request_id=f"approval-{uuid4().hex}",
            agent_id=LOCAL_APPROVAL_ACTOR,
            controller_id="local-system",
            tool_id=LOCAL_APPROVAL_TOOL_ID,
            requested_capability=LOCAL_APPROVAL_CAPABILITY,
            risk_level=CapabilityRisk.HIGH,
            privilege_level=PrivilegeLevel.ADMIN,
            reason=reason,
            target=LOCAL_APPROVAL_TARGET,
            action_description=action_description,
            scope=(
                PrivilegeScopeItem(
                    name="origin", value="local-cli"
                ),
                PrivilegeScopeItem(
                    name="os_execution", value="disabled"
                ),
            ),
            created_at=now,
            expires_at=now + ttl,
            approval_required=True,
        )
        result = self._broker.submit(
            request,
            caller_identity=RequestIdentity(
                principal_id=LOCAL_APPROVAL_ACTOR,
                identity_type=IdentityType.SERVICE,
                permission_level=PermissionLevel.ADMIN,
            ),
        )
        if result.status is not PrivilegeStatus.PENDING:
            raise RuntimeError(
                "local approval request was not accepted "
                f"({result.status.value}); nothing was queued."
            )
        return {
            "request_id": request.request_id,
            "fingerprint": privilege_request_fingerprint(request),
            "status": result.status.value,
            "expires_at": request.expires_at.isoformat(),
            "origin": "local-system",
            "os_execution_enabled": False,
            "execution_started": False,
        }


class _DecisionRollback(Exception):
    """Broker did not process the decision; roll back its writes."""


class ApprovalInboxService:
    """Pending approval read/decision over the privilege broker.

    Decisions are bound to the request fingerprint, a single-use
    server nonce, and (for allow_once/revoke) fresh user presence.
    A device principal can never allow/revoke a request it
    originated, but may deny its own request (safe direction).
    Deciding never executes anything on the OS.  List/decide are
    serialized and re-synchronized from the persistent store, so
    requests created by another local process and state surviving
    restart are always what is decided on.
    """

    def __init__(
        self,
        *,
        store: ApkStore,
        auth: ApkAuthService,
        broker: PrivilegeBroker,
        states: PersistentPrivilegeStateStore,
        inbox: PersistentApprovalInbox,
        approvals: PersistentApprovalManager | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._store = store
        self._auth = auth
        self._broker = broker
        self._states = states
        self._inbox = inbox
        self._approvals = approvals
        self._clock = clock
        self._lock = threading.Lock()

    def _sync_locked(self) -> None:
        self._states.sync_from_store()
        self._inbox.sync_from_store()
        if self._approvals is not None:
            self._approvals.sync_from_store()
        if self._recover_inconsistent_locked():
            self._states.sync_from_store()
            self._inbox.sync_from_store()
            if self._approvals is not None:
                self._approvals.sync_from_store()
        self._clear_orphan_decisions_locked()

    def _recover_inconsistent_locked(self) -> bool:
        """Repair crash divergence between state/binding/decision.

        Decisions are now atomic (one store transaction), but a
        database written by an older build could hold an approved
        request without an active binding, a pending request with
        a binding, or a decided request without its decision row.
        The first two are revoked fail-closed; the last is
        reconstructed from its binding.  All repairs commit in
        one transaction with one summary audit event.
        """

        now = self._clock()
        bindings = {
            row.request_id: row
            for row in self._store.list_approval_bindings()
        }
        revoke_requests: list[str] = []
        revoke_bindings: list[str] = []
        decisions: list[ApprovalDecisionRecord] = []
        for row in self._store.list_approval_requests():
            binding = bindings.get(row.request_id)
            if row.status == PrivilegeStatus.APPROVED.value:
                if binding is None or binding.status != "active":
                    revoke_requests.append(row.request_id)
                    continue
                if self._store.get_approval_decision(
                    row.request_id
                ) is None:
                    decisions.append(
                        ApprovalDecisionRecord(
                            approval_request_id=row.request_id,
                            fingerprint=row.fingerprint,
                            device_id=binding.approver_id.removeprefix(
                                "apk-device:"
                            ),
                            decision=(
                                ApprovalDecisionKind.ALLOW_ONCE.value
                            ),
                            resulting_status=row.status,
                            decided_at=binding.created_at,
                        )
                    )
            elif row.status == PrivilegeStatus.PENDING.value:
                if binding is not None:
                    revoke_requests.append(row.request_id)
                    revoke_bindings.append(row.request_id)
            elif row.status in (
                PrivilegeStatus.DENIED.value,
                PrivilegeStatus.REVOKED.value,
            ) and binding is not None and (
                self._store.get_approval_decision(row.request_id)
                is None
            ):
                decisions.append(
                    ApprovalDecisionRecord(
                        approval_request_id=row.request_id,
                        fingerprint=row.fingerprint,
                        device_id=binding.approver_id.removeprefix(
                            "apk-device:"
                        ),
                        decision=(
                            ApprovalDecisionKind.DENY.value
                            if row.status
                            == PrivilegeStatus.DENIED.value
                            else ApprovalDecisionKind.REVOKE.value
                        ),
                        resulting_status=row.status,
                        decided_at=binding.created_at,
                    )
                )
        changed = self._store.apply_approval_recovery(
            revoke_request_ids=revoke_requests,
            revoke_binding_request_ids=revoke_bindings,
            decision_records=decisions,
            now=now,
        )
        return changed > 0

    def _clear_orphan_decisions_locked(self) -> None:
        """Drop decision rows with no live request/binding.

        An orphan (e.g. left by an older build) must not block a
        new request that reuses the ID from being decided.  All
        orphans are cleared in one transaction with one summary
        audit event, so status sync is not O(N) write transactions.
        """

        bindings = {
            row.request_id
            for row in self._store.list_approval_bindings()
        }
        orphan_ids = [
            row.request_id
            for row in self._store.list_approval_requests()
            if row.status == PrivilegeStatus.PENDING.value
            and row.request_id not in bindings
            and self._store.get_approval_decision(row.request_id)
            is not None
        ]
        self._store.clear_orphan_approval_decisions(orphan_ids)

    def pending_count(self) -> int:
        """Actionable count, consistent with ``list_pending``."""

        with self._lock:
            self._sync_locked()
            now = self._clock()
            count = 0
            for request in self._inbox.pending_requests():
                state = self._states.get(request.request_id)
                if state is None:
                    continue
                if state.status not in (
                    PrivilegeStatus.PENDING,
                    PrivilegeStatus.APPROVED,
                ):
                    continue
                if request.expires_at <= now:
                    continue
                count += 1
            return count

    def list_pending(
        self,
        principal: AuthenticatedPrincipal,
    ) -> list[dict[str, object]]:
        with self._lock:
            self._sync_locked()
            return self._list_pending_locked(principal)

    def _list_pending_locked(
        self,
        principal: AuthenticatedPrincipal,
    ) -> list[dict[str, object]]:
        now = self._clock()
        candidates = []
        for request in self._inbox.pending_requests():
            state = self._states.get(request.request_id)
            if state is None:
                continue
            # Pending requests need a decision; approved requests are
            # listed so they can still be revoked before any use.
            if state.status not in (
                PrivilegeStatus.PENDING,
                PrivilegeStatus.APPROVED,
            ):
                continue
            if request.expires_at <= now:
                continue
            computed = privilege_request_fingerprint(request)
            if not compare_digest(computed, state.request_fingerprint):
                raise ApkApiError(
                    status=500,
                    code=ApkErrorCode.INTERNAL_ERROR,
                    message="Approval integrity check failed.",
                )
            candidates.append((request, state))
        candidates.sort(key=lambda item: item[0].created_at)
        # One transaction for every nonce in this list, however
        # many approvals are pending.
        nonces = self._auth.issue_approval_nonces(
            principal=principal,
            requests=[
                (request.request_id, state.request_fingerprint)
                for request, state in candidates
            ],
        )
        pending: list[dict[str, object]] = []
        for (request, state), (nonce, nonce_expires) in zip(
            candidates, nonces, strict=True
        ):
            pending.append(
                {
                    "request_id": request.request_id,
                    "fingerprint": state.request_fingerprint,
                    "tool_id": request.tool_id,
                    "capability": request.requested_capability,
                    "risk_level": request.risk_level.value,
                    "privilege_level": request.privilege_level.value,
                    "reason": request.reason,
                    "target": request.target,
                    "action_description": request.action_description,
                    "scope": [
                        {"name": item.name, "value": item.value}
                        for item in request.scope
                    ],
                    "status": state.status.value,
                    "created_at": request.created_at.isoformat(),
                    "expires_at": request.expires_at.isoformat(),
                    "nonce": nonce,
                    "nonce_expires_at": nonce_expires.isoformat(),
                    "can_decide": not self._is_self_request(
                        principal, request
                    ),
                    "can_deny": True,
                    "origin": request.controller_id,
                    "fresh_presence_required_for": [
                        "allow_once",
                        "revoke",
                    ],
                }
            )
        return pending

    def decide(
        self,
        principal: AuthenticatedPrincipal,
        *,
        approval_request_id: str,
        fingerprint: str,
        decision: ApprovalDecisionKind,
        nonce: str,
        fresh_presence: FreshPresence | None,
    ) -> dict[str, object]:
        with self._lock:
            self._sync_locked()
            return self._decide_locked(
                principal,
                approval_request_id=approval_request_id,
                fingerprint=fingerprint,
                decision=decision,
                nonce=nonce,
                fresh_presence=fresh_presence,
            )

    def _decide_locked(
        self,
        principal: AuthenticatedPrincipal,
        *,
        approval_request_id: str,
        fingerprint: str,
        decision: ApprovalDecisionKind,
        nonce: str,
        fresh_presence: FreshPresence | None,
    ) -> dict[str, object]:
        now = self._clock()

        def deny(status: int, code: ApkErrorCode, message: str) -> ApkApiError:
            with suppress(Exception):
                self._store.append_audit(
                    event_type="approval_decision_denied",
                    actor_id=principal.principal_id,
                    device_id=principal.device_id,
                    request_id=approval_request_id,
                    details={
                        "decision": decision.value,
                        "reason_code": code.value,
                    },
                )
            return ApkApiError(status=status, code=code, message=message)

        state = self._states.get(approval_request_id)
        if state is None:
            raise deny(
                404,
                ApkErrorCode.NOT_FOUND,
                "Approval request was not found.",
            )
        existing = self._store.get_approval_decision(
            approval_request_id
        )
        if existing is not None and not (
            existing.decision == ApprovalDecisionKind.ALLOW_ONCE.value
            and decision is ApprovalDecisionKind.REVOKE
        ):
            raise deny(
                409,
                ApkErrorCode.CONFLICT,
                "Approval request was already decided.",
            )
        request = state.request
        if decision is ApprovalDecisionKind.REVOKE:
            state_ok = state.status is PrivilegeStatus.APPROVED
        else:
            state_ok = state.status is PrivilegeStatus.PENDING
        if not state_ok:
            raise deny(
                409,
                ApkErrorCode.CONFLICT,
                "Approval request is not pending.",
            )
        if request.expires_at <= now:
            raise deny(
                409,
                ApkErrorCode.CONFLICT,
                "Approval request has expired.",
            )
        if not compare_digest(fingerprint, state.request_fingerprint):
            raise deny(
                403,
                ApkErrorCode.FORBIDDEN,
                "Approval fingerprint mismatch.",
            )
        if self._is_self_request(principal, request) and (
            decision is not ApprovalDecisionKind.DENY
        ):
            raise deny(
                403,
                ApkErrorCode.FORBIDDEN,
                "A principal cannot approve its own request.",
            )
        if decision in (
            ApprovalDecisionKind.ALLOW_ONCE,
            ApprovalDecisionKind.REVOKE,
        ) and fresh_presence is None:
            raise deny(
                403,
                ApkErrorCode.FORBIDDEN,
                "Fresh biometric/PIN presence is required.",
            )
        if decision in (
            ApprovalDecisionKind.ALLOW_ONCE,
            ApprovalDecisionKind.REVOKE,
        ) and fresh_presence is not None:
            # Deny is the safe direction: a stale fresh-presence
            # assertion must never block denying a request.
            age = now - fresh_presence.authenticated_at
            if age > timedelta(seconds=120) or age < timedelta(
                seconds=-30
            ):
                raise deny(
                    403,
                    ApkErrorCode.FORBIDDEN,
                    "Fresh user presence is stale.",
                )
        if not self._auth.consume_approval_nonce(
            principal=principal,
            approval_request_id=approval_request_id,
            fingerprint=fingerprint,
            nonce=nonce,
        ):
            raise deny(
                403,
                ApkErrorCode.FORBIDDEN,
                "Approval nonce is invalid or already used.",
            )

        expected_status = {
            ApprovalDecisionKind.ALLOW_ONCE: (
                PrivilegeStatus.APPROVED
            ),
            ApprovalDecisionKind.DENY: PrivilegeStatus.DENIED,
            ApprovalDecisionKind.REVOKE: PrivilegeStatus.REVOKED,
        }[decision]
        # State transition, approval binding, decision row, and
        # audit commit or roll back as one store transaction
        # (nested helper transactions join via savepoints).  A
        # crash or write failure cannot leave an approved state
        # without its binding, or a binding without its decision.
        try:
            with self._store.transaction():
                if decision is ApprovalDecisionKind.REVOKE:
                    result = self._broker.revoke(
                        request_id=approval_request_id,
                        actor=principal.identity,
                    )
                else:
                    command = ApprovalCommand(
                        request_id=approval_request_id,
                        request_fingerprint=fingerprint,
                        approver_id=principal.principal_id,
                        decision=(
                            ApprovalDecision.ALLOW_ONCE
                            if decision
                            is ApprovalDecisionKind.ALLOW_ONCE
                            else ApprovalDecision.DENY
                        ),
                        timestamp=now,
                        expires_at=(
                            request.expires_at
                            if decision
                            is ApprovalDecisionKind.ALLOW_ONCE
                            else None
                        ),
                    )
                    result = self._broker.apply_approval(
                        request_id=approval_request_id,
                        command=command,
                        approver=principal.identity,
                    )
                if result.status is not expected_status:
                    raise _DecisionRollback
                recorded = self._store.record_approval_decision(
                    approval_request_id=approval_request_id,
                    fingerprint=fingerprint,
                    device_id=principal.device_id,
                    decision=decision.value,
                    resulting_status=result.status.value,
                    now=now,
                )
                self._store.append_audit(
                    event_type="approval_decision",
                    actor_id=principal.principal_id,
                    device_id=principal.device_id,
                    request_id=approval_request_id,
                    details={
                        "decision": decision.value,
                        "resulting_status": result.status.value,
                        "fresh_presence": (
                            fresh_presence.method.value
                            if fresh_presence
                            and decision
                            is not ApprovalDecisionKind.DENY
                            else "none"
                        ),
                        "decision_recorded": recorded,
                    },
                )
        except _DecisionRollback:
            # Reload in-memory views from the rolled-back store,
            # then audit the denial outside the transaction.  The
            # nonce is spent, so the client re-lists for a new one.
            with suppress(Exception):
                self._sync_locked()
            raise deny(
                409,
                ApkErrorCode.CONFLICT,
                "Approval decision was not processed.",
            ) from None
        except BaseException:
            with suppress(Exception):
                self._sync_locked()
            raise
        return {
            "request_id": approval_request_id,
            "decision": decision.value,
            "status": result.status.value,
            "processed": result.status
            in (
                PrivilegeStatus.APPROVED,
                PrivilegeStatus.DENIED,
                PrivilegeStatus.REVOKED,
            ),
            "os_execution_enabled": False,
            "execution_started": False,
            "fresh_presence_asserted_by_client": True,
        }

    @staticmethod
    def _is_self_request(
        principal: AuthenticatedPrincipal,
        request: PrivilegeRequest,
    ) -> bool:
        return request.controller_id in (
            principal.device_id,
            principal.principal_id,
        )


@dataclass(slots=True)
class ApkServerRuntime:
    data_dir: Path
    settings: ServerSettings
    store: ApkStore
    auth: ApkAuthService
    api: ApkApi
    chat_service: ApkChatService
    approvals: ApprovalInboxService
    authorizer: SecurityAuthorizer
    provider_registry: ProviderRegistry
    provider_status: str
    provider_id: str | None
    privilege_states: PersistentPrivilegeStateStore
    privilege_inbox: PersistentApprovalInbox
    privilege_broker: PrivilegeBroker
    approval_producer: LocalApprovalProducer | None = None
    certificate: CertificateInfo | None = None

    @property
    def server_id(self) -> str:
        return self.store.server_id()

    def provider_available(self) -> bool:
        return any(
            identity.status is ProviderStatus.ACTIVE
            for identity in self.provider_registry.list()
        )

    def status_for(
        self,
        principal: AuthenticatedPrincipal,
    ) -> dict[str, object]:
        device = self.store.get_device(principal.device_id)
        return {
            "server_id": self.server_id,
            "server_version": SERVER_VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "bind_host": self.settings.bind_host,
            "port": self.settings.port,
            "device_id": principal.device_id,
            "device_name": device.name if device else "",
            "device_status": (
                device.status.value if device else "unknown"
            ),
            "scopes": [scope.value for scope in principal.scopes],
            "provider_available": self.provider_available(),
            "provider_id": self.provider_id,
            "provider_status": self.provider_status,
            "pending_approval_count": self.approvals.pending_count(),
            "os_execution_enabled": False,
            "approval_producer_available": (
                self.approval_producer is not None
            ),
            "fresh_presence_asserted_by_client": True,
        }

    def ensure_certificate(
        self,
        *,
        rotate: bool = False,
    ) -> CertificateInfo:
        if rotate:
            # Revoke first (fail closed): if certificate creation
            # then fails, old tokens are already dead and devices
            # simply pair again once a certificate exists.
            self.auth.revoke_all_for_certificate_rotation()
            self.chat_service.revoke_all_views()
        certificate = ensure_certificate(
            self.data_dir,
            bind_host=self.settings.bind_host,
            server_id=self.server_id,
            rotate=rotate,
        )
        validate_certificate_covers_bind(
            certificate, self.settings.bind_host
        )
        # Bind future pairing codes to this fingerprint.  During
        # rotation the marker was cleared with the revocations;
        # it is only set again once the new certificate exists
        # and covers the bind.
        self.store.set_certificate_fingerprint(
            certificate.fingerprint_sha256
        )
        self.certificate = certificate
        return certificate

    def create_local_approval_request(
        self,
        *,
        reason: str,
        action_description: str,
        ttl: timedelta = timedelta(minutes=10),
    ) -> dict[str, object]:
        if self.approval_producer is None:  # pragma: no cover
            raise RuntimeError("approval producer is unavailable.")
        return self.approval_producer.create_request(
            reason=reason,
            action_description=action_description,
            ttl=ttl,
        )

    def build_https_server(
        self,
        *,
        port: int | None = None,
    ) -> ApkHttpsServer:
        certificate = self.certificate or self.ensure_certificate()
        # Fail closed even for a cached/manually swapped
        # certificate: it must cover the bind, and pairing codes
        # bound to a previous fingerprint stop redeeming.
        validate_certificate_covers_bind(
            certificate, self.settings.bind_host
        )
        self.store.set_certificate_fingerprint(
            certificate.fingerprint_sha256
        )
        return ApkHttpsServer(
            api=self.api,
            bind_host=self.settings.bind_host,
            port=self.settings.port if port is None else port,
            cert_path=certificate.cert_path,
            key_path=certificate.key_path,
        )

    def close(self) -> None:
        self.store.close()


def _load_certificate_or_none(
    data_dir: Path,
) -> CertificateInfo | None:
    """Load the certificate if valid; composition must not fail
    just because it expired (local producer/revoke still work, and
    ``build_https_server``/setup --rotate-cert surface the error
    with recovery instructions)."""

    try:
        return load_certificate(data_dir)
    except CertificateError:
        return None


def _groq_registration_if_configured() -> ProviderRegistration | None:
    """Load Groq only from local host configuration, never the APK."""

    from providers.groq.config import GroqConfig
    from providers.groq.registration import groq_provider_registration
    from providers.groq.runtime import load_groq_provider_registration

    if os.environ.get("GROQ_API_KEY", "").strip():
        return groq_provider_registration(config=GroqConfig.from_env())
    try:
        env_path = provider_env_path("groq")
    except Exception:
        return None
    if env_path.is_file() and not env_path.is_symlink():
        return load_groq_provider_registration()
    return None


def build_runtime(
    *,
    data_dir: Path,
    settings: ServerSettings | None = None,
    auth_config: AuthConfig | None = None,
    provider_registrations: tuple[ProviderRegistration, ...] = (),
    clock: Callable[[], datetime] = _utc_now,
) -> ApkServerRuntime:
    """Compose the full backend.  Injected providers are for tests or
    explicit local composition; by default Groq is loaded only when
    configured locally on the host (provider_mode auto/groq)."""

    effective_settings = settings or ServerSettings.load(data_dir)
    store = ApkStore(data_dir / "alcyone-server.db", clock=clock)
    store.initialize()
    store.prune_expired(clock())
    auth = ApkAuthService(store, config=auth_config, clock=clock)
    audit_adapter = _StoreAuditAdapter(store)

    rules = default_policy_rules()
    rules.update(default_api_policy_rules())
    # Submitting a request is not executing it: the privilege
    # broker's pending approval is the approval gate, so the
    # authorizer rule itself must not require a prior approval.
    rules[LOCAL_APPROVAL_TOOL_ID] = PolicyRule(
        action_name=LOCAL_APPROVAL_TOOL_ID,
        category=ActionCategory.SENSITIVE,
        required_permission=PermissionLevel.ADMIN,
    )
    authorizer = SecurityAuthorizer(
        RulePolicyEngine(rules),
        StrictPermissionChecker(
            InMemoryApprovalStore(), clock=clock
        ),
        audit_adapter,
        clock=clock,
    )

    registry = ProviderRegistry()
    provider_status = "unavailable"
    provider_id: str | None = None
    registrations = list(provider_registrations)
    if not registrations and effective_settings.provider_mode in (
        "auto",
        "groq",
    ):
        try:
            groq = _groq_registration_if_configured()
        except Exception:
            groq = None
            provider_status = "configuration_error"
        if groq is not None:
            registrations.append(groq)
    for registration in registrations:
        registry.register(
            registration.identity.provider_id,
            registration.factory,
            identity=registration.identity,
        )
        if registration.identity.status is ProviderStatus.ACTIVE:
            provider_status = "available"
            provider_id = registration.identity.provider_id

    orchestrator = AIOrchestrator(
        registry=registry,
        router=TaskRouter(registry, clock=clock),
        authorizer=authorizer,
        result_validator=StrictResultValidator(clock=clock),
        audit_sink=audit_adapter,
        clock=clock,
    )
    master_ai = MasterAIService(
        planner=ChatOnlyPlanner(clock=clock),
        orchestrator=_OrchestratorAdapter(orchestrator),
        task_tree=TaskTreeController(
            OrchestrationLimits(
                max_concurrent_tasks=4,
                task_timeout_seconds=60.0,
            ),
            clock=clock,
        ),
        audit=audit_adapter,
        conversation_context=ConversationContextStore(
            max_turns=20,
            max_chars=8_000,
        ),
        request_guard=MasterAIRequestGuard(),
        clock=clock,
    )

    controllers = ControllerRegistry()
    remote_sessions = RemoteSessionManager(
        controllers=controllers,
        lifetime=timedelta(minutes=15),
        clock=clock,
        id_factory=_new_id,
    )
    channel_gateway = ChannelGateway(
        channel=ChannelKind.APK,
        controllers=controllers,
        sessions=remote_sessions,
        replay=MessageReplayGuard(
            max_age=timedelta(minutes=5),
            clock=clock,
        ),
        rate_limiter=FixedWindowChannelRateLimiter(
            limit=30,
            window=timedelta(minutes=1),
            clock=clock,
        ),
        master_ai=master_ai,
        audit=audit_adapter,
        output_filter=ChannelOutputFilter(),
        max_message_chars=8_000,
        request_ttl=timedelta(seconds=45),
        clock=clock,
        id_factory=_new_id,
    )

    privilege_states = PersistentPrivilegeStateStore(
        store, clock=clock
    )
    privilege_inbox = PersistentApprovalInbox(store)
    privilege_approvals = PersistentApprovalManager(
        store=store,
        states=privilege_states,
        clock=clock,
        id_factory=_new_id,
    )
    action_registry = PrivilegeActionRegistry()
    action_registry.register(
        PrivilegeActionDefinition(
            tool_id=LOCAL_APPROVAL_TOOL_ID,
            capability=LOCAL_APPROVAL_CAPABILITY,
            risk_level=CapabilityRisk.HIGH,
            privilege_level=PrivilegeLevel.ADMIN,
            required_permission=PermissionLevel.ADMIN,
            approval_required=True,
            allowed_targets=frozenset({LOCAL_APPROVAL_TARGET}),
        )
    )
    actor_registry = PrivilegeActorRegistry()
    actor_registry.register(LOCAL_APPROVAL_ACTOR)
    privilege_broker = PrivilegeBroker(
        actions=action_registry,
        actors=actor_registry,
        authorizer=authorizer,
        states=privilege_states,
        approvals=privilege_approvals,
        replay=PrivilegeReplayStore(),
        executor=DisabledPrivilegedExecutor(),
        notifier=privilege_inbox,
        audit=audit_adapter,
        clock=clock,
    )
    # Rehydrate persistent approval state/inbox/bindings; a broken
    # fingerprint binding fails composition closed.
    privilege_states.sync_from_store()
    privilege_inbox.sync_from_store()
    privilege_approvals.sync_from_store()
    approvals = ApprovalInboxService(
        store=store,
        auth=auth,
        broker=privilege_broker,
        states=privilege_states,
        inbox=privilege_inbox,
        approvals=privilege_approvals,
        clock=clock,
    )
    approval_producer = LocalApprovalProducer(
        broker=privilege_broker, clock=clock
    )

    runtime_holder: dict[str, ApkServerRuntime] = {}

    def provider_available() -> bool:
        runtime = runtime_holder.get("runtime")
        return bool(runtime and runtime.provider_available())

    chat_service = ApkChatService(
        gateway=channel_gateway,
        controllers=controllers,
        sessions=remote_sessions,
        provider_available=provider_available,
        clock=clock,
    )

    def status_provider(
        principal: AuthenticatedPrincipal,
    ) -> dict[str, object]:
        return runtime_holder["runtime"].status_for(principal)

    api = ApkApi(
        store=store,
        auth=auth,
        chat=chat_service,
        approvals=approvals,
        status_provider=status_provider,
        on_logout=chat_service.revoke_device_view,
        clock=clock,
    )
    tools = ApiToolRegistry()
    api.register_tools(tools)
    gateway = ControllerApiGateway(
        sessions=_ApkSessionValidator(auth),
        authorizer=authorizer,
        tools=tools,
        rate_limiter=FixedWindowRateLimiter(
            RateLimitConfig(
                max_requests=120,
                window=timedelta(minutes=1),
            ),
            clock=clock,
        ),
        audit=audit_adapter,
        max_request_chars=20_000,
        clock=clock,
        identity_type=IdentityType.USER,
        allowed_protocol_versions=(PROTOCOL_VERSION,),
        replay_guard=_StoreReplayGuard(store, clock),
        principal_id_prefix="apk-device:",
    )
    api.bind_gateway(gateway)

    runtime = ApkServerRuntime(
        data_dir=data_dir,
        settings=effective_settings,
        store=store,
        auth=auth,
        api=api,
        chat_service=chat_service,
        approvals=approvals,
        authorizer=authorizer,
        provider_registry=registry,
        provider_status=provider_status,
        provider_id=provider_id,
        privilege_states=privilege_states,
        privilege_inbox=privilege_inbox,
        privilege_broker=privilege_broker,
        approval_producer=approval_producer,
        certificate=_load_certificate_or_none(data_dir),
    )
    runtime_holder["runtime"] = runtime
    return runtime
