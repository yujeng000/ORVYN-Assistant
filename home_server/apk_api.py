"""Typed JSON API for the ALCYONE APK backend.

Routes (protocol 1.0, HTTPS only, LAN/VPN bind):
  POST /v1/pairing/redeem
  POST /v1/auth/refresh
  GET  /v1/status
  POST /v1/chat
  GET  /v1/approvals
  POST /v1/approvals/{request_id}/decision
  POST /v1/auth/logout
  GET  /healthz

Authenticated actions are dispatched through the existing
ControllerApiGateway (session validation, replay claim, rate limit,
SecurityAuthorizer policy, audit).  This layer adds strict JSON
schema validation, device scope checks, and persistent idempotency
for chat and approval decisions.  It is not a parallel authorization
path: policy denial in the gateway always wins.

Idempotency semantics: the request hash covers only semantic fields
(route + payload), never request_id/timestamp/nonce/fresh-presence,
so a realistic retry with fresh envelope fields matches.  Errors
are not cached; the claim is released so the retry re-executes.
Chat answers are never stored in plaintext in the database: only a
hash/metadata record persists, plus a short-lived in-memory copy
for immediate retries.  After that window (or a restart) a retry
with the same key gets an honest 409 "already completed, answer not
retained" instead of a second provider call; sending again needs a
new idempotency key.  Approval-decision responses contain no
secrets and remain fully replayable from the database.
"""

import hashlib
import ipaddress
import json
import re
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Protocol

from controller_api.contracts import (
    ApiErrorCode as GatewayErrorCode,
)
from controller_api.contracts import (
    ApiParameter,
    ApiPayload,
    ApiRequest,
    ApiStatus,
)
from controller_api.gateway import ControllerApiGateway
from controller_api.policy import (
    API_APK_APPROVAL_DECIDE,
    API_APK_APPROVAL_READ,
    API_APK_CHAT,
    API_APK_LOGOUT,
    API_APK_STATUS_READ,
)
from controller_api.tools import (
    ApiToolContext,
    ApiToolDefinition,
    ApiToolRegistry,
)
from home_server.apk_auth import ApkAuthService
from home_server.apk_chat import ChatOutcome
from home_server.apk_contracts import (
    MAX_BODY_BYTES,
    MAX_CHAT_CHARS,
    MAX_DEVICE_NAME_CHARS,
    MAX_RESPONSE_BYTES,
    PROTOCOL_VERSION,
    ApkApiError,
    ApkErrorCode,
    ApkScope,
    ApprovalDecisionKind,
    AuthenticatedPrincipal,
    FreshPresence,
    FreshPresenceMethod,
)
from home_server.apk_store import ApkStore

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$")
_FINGERPRINT_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_APPROVAL_PATH = re.compile(
    r"^/v1/approvals/([A-Za-z0-9][A-Za-z0-9._-]{0,127})/decision$"
)
_TOKEN_PATTERN = re.compile(r"^alcyone_at_[A-Za-z0-9_-]{20,200}$")

CHAT_RATE_LIMIT = 20
DECISION_RATE_LIMIT = 10
AUTHENTICATED_RATE_LIMIT = 120
_RATE_WINDOW = timedelta(minutes=1)
_APP_VERSION_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$")


class _DeviceRateLimiter:
    """Bounded in-memory per-device fixed-window limiter.

    Checked before the gateway replay claim and before any
    scope-denied audit, so an authenticated flood cannot grow
    replay rows or audit events per rejected request.
    """

    def __init__(self, *, max_entries: int = 1024) -> None:
        self._lock = threading.Lock()
        self._buckets: OrderedDict[
            str, tuple[datetime, int]
        ] = OrderedDict()
        self._max_entries = max_entries

    def allow(
        self,
        device_id: str,
        *,
        limit: int,
        window: timedelta,
        now: datetime,
    ) -> bool:
        with self._lock:
            entry = self._buckets.get(device_id)
            if entry is None:
                while len(self._buckets) >= self._max_entries:
                    victim = next(
                        (
                            key
                            for key, (start, _count)
                            in self._buckets.items()
                            if start + window <= now
                        ),
                        None,
                    )
                    if victim is None:
                        victim = next(iter(self._buckets))
                    self._buckets.pop(victim, None)
                start, count = now, 0
            else:
                start, count = entry
                if start + window <= now:
                    start, count = now, 0
            if count >= limit:
                self._buckets[device_id] = (start, count)
                self._buckets.move_to_end(device_id)
                return False
            self._buckets[device_id] = (start, count + 1)
            self._buckets.move_to_end(device_id)
            return True


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ChatBoundary(Protocol):
    def chat(
        self,
        principal: AuthenticatedPrincipal,
        *,
        request_id: str,
        text: str,
        device_name: str = "",
    ) -> ChatOutcome:
        ...


class ApprovalBoundary(Protocol):
    def list_pending(
        self,
        principal: AuthenticatedPrincipal,
    ) -> list[dict[str, object]]:
        ...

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
        ...


StatusProvider = Callable[[AuthenticatedPrincipal], dict[str, object]]


def _invalid(message: str) -> ApkApiError:
    return ApkApiError(
        status=400,
        code=ApkErrorCode.INVALID_REQUEST,
        message=message,
    )


def _unauthorized() -> ApkApiError:
    return ApkApiError(
        status=401,
        code=ApkErrorCode.UNAUTHORIZED,
        message="Authentication failed.",
    )


class ApkApi:
    def __init__(
        self,
        *,
        store: ApkStore,
        auth: ApkAuthService,
        chat: ChatBoundary,
        approvals: ApprovalBoundary,
        status_provider: StatusProvider,
        on_logout: Callable[[str], None] | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._store = store
        self._auth = auth
        self._chat = chat
        self._approvals = approvals
        self._status_provider = status_provider
        self._on_logout = on_logout
        self._clock = clock
        self._gateway: ControllerApiGateway | None = None
        self._chat_cache_lock = threading.Lock()
        self._chat_cache: dict[
            tuple[str, str], tuple[datetime, dict[str, object]]
        ] = {}
        self._last_prune: datetime | None = None
        self._device_limiter = _DeviceRateLimiter()

    def bind_gateway(self, gateway: ControllerApiGateway) -> None:
        self._gateway = gateway

    # -- tool registration -------------------------------------------------

    def register_tools(self, registry: ApiToolRegistry) -> None:
        registry.register(
            ApiToolDefinition(
                action=API_APK_STATUS_READ,
                contextual_handler=_ToolHandler(self._tool_status),
            )
        )
        registry.register(
            ApiToolDefinition(
                action=API_APK_CHAT,
                contextual_handler=_ToolHandler(self._tool_chat),
            )
        )
        registry.register(
            ApiToolDefinition(
                action=API_APK_APPROVAL_READ,
                contextual_handler=_ToolHandler(self._tool_approvals),
            )
        )
        registry.register(
            ApiToolDefinition(
                action=API_APK_APPROVAL_DECIDE,
                contextual_handler=_ToolHandler(self._tool_decide),
            )
        )
        registry.register(
            ApiToolDefinition(
                action=API_APK_LOGOUT,
                contextual_handler=_ToolHandler(self._tool_logout),
            )
        )

    def _principal_from_context(
        self,
        context: ApiToolContext,
    ) -> AuthenticatedPrincipal:
        principal = self._auth.authenticate_token_hash(
            context.session_id
        )
        if principal is None or principal.device_id != context.client_id:
            raise _unauthorized()
        return principal

    def _tool_status(
        self,
        payload: ApiPayload,
        context: ApiToolContext,
    ) -> dict[str, object]:
        _ = payload
        principal = self._principal_from_context(context)
        return self._status_provider(principal)

    def _tool_chat(
        self,
        payload: ApiPayload,
        context: ApiToolContext,
    ) -> dict[str, object]:
        principal = self._principal_from_context(context)
        fields = _payload_fields(payload)
        device = self._store.get_device(principal.device_id)
        outcome = self._chat.chat(
            principal,
            request_id=context.request_id,
            text=str(fields["text"]),
            device_name=device.name if device else "",
        )
        self._store.append_audit(
            event_type="chat_completed",
            actor_id=principal.principal_id,
            device_id=principal.device_id,
            request_id=context.request_id,
            details={"master_status": outcome.master_status},
        )
        return {
            "text": outcome.text,
            "master_status": outcome.master_status,
            "chat_request_id": outcome.request_id,
        }

    def _tool_approvals(
        self,
        payload: ApiPayload,
        context: ApiToolContext,
    ) -> dict[str, object]:
        _ = payload
        principal = self._principal_from_context(context)
        pending = self._approvals.list_pending(principal)
        return {
            "pending_count": len(pending),
            "pending": pending,
            "os_execution_enabled": False,
            "fresh_presence_asserted_by_client": True,
        }

    def _tool_decide(
        self,
        payload: ApiPayload,
        context: ApiToolContext,
    ) -> dict[str, object]:
        principal = self._principal_from_context(context)
        fields = _payload_fields(payload)
        fresh: FreshPresence | None = None
        if fields["fresh_method"]:
            fresh = FreshPresence(
                method=FreshPresenceMethod(str(fields["fresh_method"])),
                authenticated_at=_parse_timestamp(
                    str(fields["fresh_at"])
                ),
            )
        return self._approvals.decide(
            principal,
            approval_request_id=str(fields["approval_request_id"]),
            fingerprint=str(fields["fingerprint"]),
            decision=ApprovalDecisionKind(str(fields["decision"])),
            nonce=str(fields["nonce"]),
            fresh_presence=fresh,
        )

    def _tool_logout(
        self,
        payload: ApiPayload,
        context: ApiToolContext,
    ) -> dict[str, object]:
        _ = payload
        principal = self._principal_from_context(context)
        self._auth.logout(principal)
        if self._on_logout is not None:
            self._on_logout(principal.device_id)
        return {"logged_out": True}

    # -- HTTP-facing dispatch ------------------------------------------------

    def handle(
        self,
        *,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        client_ip: str,
    ) -> tuple[int, dict[str, object]]:
        request_id = "unknown"
        try:
            self._maybe_prune()
            if "?" in path or "#" in path:
                raise _invalid("Query strings are not accepted.")
            if len(body) > MAX_BODY_BYTES:
                raise ApkApiError(
                    status=413,
                    code=ApkErrorCode.PAYLOAD_TOO_LARGE,
                    message="Request body is too large.",
                )
            route = self._route(method, path)
            if route == "health":
                if not _is_loopback(client_ip):
                    raise ApkApiError(
                        status=404,
                        code=ApkErrorCode.NOT_FOUND,
                        message="Not found.",
                    )
                return 200, self._envelope(
                    "health", {"status": "ok"}
                )
            if route in ("pairing", "refresh"):
                data = self._parse_body(headers, body)
                request_id = self._validate_envelope_fields(data)
                if route == "pairing":
                    result = self._handle_pairing(data, client_ip)
                else:
                    result = self._handle_refresh(data, client_ip)
                return 200, self._envelope(request_id, result)

            principal, request_id, timestamp = self._authenticate(
                route=route,
                headers=headers,
                body=body,
                client_ip=client_ip,
            )
            if route != "logout" and not self._device_limiter.allow(
                principal.device_id,
                limit=AUTHENTICATED_RATE_LIMIT,
                window=_RATE_WINDOW,
                now=self._clock(),
            ):
                with suppress(Exception):
                    self._store.append_audit_sampled(
                        event_type="authenticated_rate_limited",
                        sample_key=(
                            "authenticated_rate_limited:"
                            f"{principal.device_id}"
                        ),
                        actor_id=principal.principal_id,
                        device_id=principal.device_id,
                        details={"route": route},
                    )
                raise ApkApiError(
                    status=429,
                    code=ApkErrorCode.RATE_LIMITED,
                    message="Rate limit exceeded.",
                )
            return self._dispatch_authenticated(
                route=route,
                path=path,
                headers=headers,
                body=body,
                principal=principal,
                request_id=request_id,
                timestamp=timestamp,
            )
        except ApkApiError as error:
            return error.status, self._error_envelope(
                request_id, error
            )
        except Exception:
            internal_error = ApkApiError(
                status=500,
                code=ApkErrorCode.INTERNAL_ERROR,
                message="Internal server error.",
            )
            return 500, self._error_envelope(
                request_id, internal_error
            )

    @staticmethod
    def _route(method: str, path: str) -> str:
        routes = {
            ("GET", "/healthz"): "health",
            ("POST", "/v1/pairing/redeem"): "pairing",
            ("POST", "/v1/auth/refresh"): "refresh",
            ("GET", "/v1/status"): "status",
            ("POST", "/v1/chat"): "chat",
            ("GET", "/v1/approvals"): "approvals",
            ("POST", "/v1/auth/logout"): "logout",
        }
        route = routes.get((method, path))
        if route is not None:
            return route
        if method == "POST" and _APPROVAL_PATH.fullmatch(path):
            return "decision"
        known_paths = {known for _, known in routes}
        if path in known_paths or _APPROVAL_PATH.fullmatch(path):
            raise ApkApiError(
                status=405,
                code=ApkErrorCode.INVALID_REQUEST,
                message="Method not allowed.",
            )
        raise ApkApiError(
            status=404,
            code=ApkErrorCode.NOT_FOUND,
            message="Not found.",
        )

    # -- unauthenticated routes --------------------------------------------

    def _handle_pairing(
        self,
        data: dict[str, object],
        client_ip: str,
    ) -> dict[str, object]:
        _require_exact_keys(
            data,
            {
                "protocol_version",
                "request_id",
                "timestamp",
                "pairing_code",
                "device_name",
                "app_version",
            },
        )
        pairing_code = _require_str(data, "pairing_code", max_chars=64)
        device_name = _require_str(
            data, "device_name", max_chars=MAX_DEVICE_NAME_CHARS
        )
        if not device_name.strip() or any(
            ord(char) < 32
            or ord(char) == 127
            or "\u202a" <= char <= "\u202e"
            or "\u2066" <= char <= "\u2069"
            for char in device_name
        ):
            raise _invalid("device_name is invalid.")
        app_version = _require_str(data, "app_version", max_chars=32)
        if _APP_VERSION_PATTERN.fullmatch(app_version) is None:
            raise _invalid("app_version is invalid.")
        pair = self._auth.redeem_pairing(
            pairing_code=pairing_code,
            device_name=device_name.strip(),
            app_version=app_version,
            protocol_version=PROTOCOL_VERSION,
            client_ip=client_ip,
        )
        result = pair.to_wire()
        result["server_id"] = self._store.server_id()
        return result

    def _handle_refresh(
        self,
        data: dict[str, object],
        client_ip: str,
    ) -> dict[str, object]:
        _require_exact_keys(
            data,
            {
                "protocol_version",
                "request_id",
                "timestamp",
                "refresh_token",
            },
        )
        refresh_token = _require_str(
            data, "refresh_token", max_chars=256
        )
        pair = self._auth.refresh(
            refresh_token=refresh_token,
            client_ip=client_ip,
        )
        result = pair.to_wire()
        result["server_id"] = self._store.server_id()
        return result

    # -- authenticated routes ------------------------------------------------

    def _authenticate(
        self,
        *,
        route: str,
        headers: Mapping[str, str],
        body: bytes,
        client_ip: str,
    ) -> tuple[AuthenticatedPrincipal, str, datetime]:
        authorization = headers.get("authorization", "")
        if not authorization.startswith("Bearer "):
            self._audit_auth_failure(route, client_ip)
            raise _unauthorized()
        token = authorization.removeprefix("Bearer ")
        if _TOKEN_PATTERN.fullmatch(token) is None:
            self._audit_auth_failure(route, client_ip)
            raise _unauthorized()
        principal = self._auth.authenticate(token)
        if principal is None:
            self._audit_auth_failure(route, client_ip)
            raise _unauthorized()

        if route in ("status", "approvals"):
            if body:
                raise _invalid("GET requests must not carry a body.")
            request_id = headers.get("x-request-id", "")
            _validate_request_id(request_id)
            if headers.get("x-protocol-version") != PROTOCOL_VERSION:
                raise _invalid("Unsupported protocol version.")
            timestamp = _parse_timestamp(
                headers.get("x-timestamp", "")
            )
            self._validate_timestamp_window(timestamp)
            return principal, request_id, timestamp

        data = self._parse_body(headers, body)
        request_id = self._validate_envelope_fields(data)
        timestamp = _parse_timestamp(str(data["timestamp"]))
        # Stash parsed body for dispatch via a thread-unsafe attribute
        # is avoided; dispatch re-parses the (bounded) body.
        return principal, request_id, timestamp

    def _audit_auth_failure(self, route: str, client_ip: str) -> None:
        # Sampled: an unauthenticated flood cannot force unbounded
        # fsync-bound audit writes.
        with suppress(Exception):
            self._store.append_audit_sampled(
                event_type="auth_failed",
                sample_key=f"auth_failed:{client_ip}",
                details={"route": route, "client_ip": client_ip},
            )

    def _maybe_prune(self) -> None:
        now = self._clock()
        if (
            self._last_prune is not None
            and now - self._last_prune < timedelta(minutes=15)
        ):
            return
        self._last_prune = now
        with suppress(Exception):
            self._store.prune_expired(now)

    def _dispatch_authenticated(
        self,
        *,
        route: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        principal: AuthenticatedPrincipal,
        request_id: str,
        timestamp: datetime,
    ) -> tuple[int, dict[str, object]]:
        (
            action,
            scope,
            payload,
            idempotency_key,
            semantic,
        ) = self._prepare_action(
            route=route,
            path=path,
            headers=headers,
            body=body,
        )
        if not principal.has_scope(scope):
            with suppress(Exception):
                self._store.append_audit_sampled(
                    event_type="scope_denied",
                    sample_key=(
                        f"scope_denied:{principal.device_id}:{action}"
                    ),
                    actor_id=principal.principal_id,
                    device_id=principal.device_id,
                    request_id=request_id,
                    details={"action": action, "scope": scope.value},
                )
            raise ApkApiError(
                status=403,
                code=ApkErrorCode.FORBIDDEN,
                message="Device scope does not allow this action.",
            )

        if idempotency_key is None:
            return self._call_gateway(
                action=action,
                payload=payload,
                principal=principal,
                request_id=request_id,
                timestamp=timestamp,
            )

        request_hash = hashlib.sha256(
            json.dumps(
                {"route": route, "semantic": semantic},
                separators=(",", ":"),
                sort_keys=True,
            ).encode()
        ).hexdigest()
        now = self._clock()
        existing = self._store.get_idempotency(
            device_id=principal.device_id,
            idempotency_key=idempotency_key,
            now=now,
        )
        if existing is not None:
            if existing.request_hash != request_hash:
                raise ApkApiError(
                    status=409,
                    code=ApkErrorCode.CONFLICT,
                    message=(
                        "Idempotency key was already used with a "
                        "different request."
                    ),
                )
            if existing.state == "completed":
                if existing.response_json is not None and (
                    existing.status_code is not None
                ):
                    stored = json.loads(existing.response_json)
                    stored["request_id"] = request_id
                    return existing.status_code, stored
                # Chat: answer text is not in the database.  Serve
                # the short-lived in-memory copy if present.
                cached = self._chat_cache_get(
                    principal.device_id, idempotency_key
                )
                if cached is not None:
                    envelope = self._envelope(request_id, cached)
                    return existing.status_code or 200, envelope
                raise ApkApiError(
                    status=409,
                    code=ApkErrorCode.CONFLICT,
                    message=(
                        "This chat request already completed and "
                        "its answer was not retained. Send again "
                        "with a new idempotency key if needed."
                    ),
                )
            raise ApkApiError(
                status=409,
                code=ApkErrorCode.CONFLICT,
                message="An identical request is still in progress.",
            )

        rate_limit = (
            CHAT_RATE_LIMIT if route == "chat" else DECISION_RATE_LIMIT
        )
        if not self._store.consume_rate_limit(
            bucket=f"{route}:device:{principal.device_id}",
            limit=rate_limit,
            window=_RATE_WINDOW,
            now=now,
        ):
            raise ApkApiError(
                status=429,
                code=ApkErrorCode.RATE_LIMITED,
                message="Rate limit exceeded.",
            )

        claimed = self._store.claim_idempotency(
            device_id=principal.device_id,
            idempotency_key=idempotency_key,
            request_id=request_id,
            request_hash=request_hash,
            now=now,
        )
        if not claimed:
            raise ApkApiError(
                status=409,
                code=ApkErrorCode.CONFLICT,
                message="An identical request is still in progress.",
            )

        try:
            status, envelope = self._call_gateway(
                action=action,
                payload=payload,
                principal=principal,
                request_id=request_id,
                timestamp=timestamp,
            )
        except BaseException:
            self._store.release_idempotency(
                device_id=principal.device_id,
                idempotency_key=idempotency_key,
            )
            raise
        if status >= 400:
            # Never cache errors: a realistic retry re-executes.
            self._store.release_idempotency(
                device_id=principal.device_id,
                idempotency_key=idempotency_key,
            )
            return status, envelope
        if len(
            json.dumps(
                envelope, separators=(",", ":"), sort_keys=True
            ).encode("utf-8")
        ) > MAX_RESPONSE_BYTES:
            # An oversize answer must not become a permanently
            # cached 500: release the claim so a retry re-executes
            # instead of replaying an undeliverable response.
            self._store.release_idempotency(
                device_id=principal.device_id,
                idempotency_key=idempotency_key,
            )
            oversize = ApkApiError(
                status=502 if route == "chat" else 500,
                code=(
                    ApkErrorCode.PROVIDER_ERROR
                    if route == "chat"
                    else ApkErrorCode.INTERNAL_ERROR
                ),
                message="Response is too large.",
            )
            return oversize.status, self._error_envelope(
                request_id, oversize
            )
        if route == "chat":
            data = envelope.get("data")
            data_dict = data if isinstance(data, dict) else {}
            self._chat_cache_put(
                principal.device_id, idempotency_key, data_dict
            )
            self._store.complete_idempotency(
                device_id=principal.device_id,
                idempotency_key=idempotency_key,
                status_code=status,
                response_json=None,
                now=now,
                response_hash=hashlib.sha256(
                    json.dumps(
                        data_dict,
                        separators=(",", ":"),
                        sort_keys=True,
                    ).encode()
                ).hexdigest(),
                response_meta={
                    "master_status": data_dict.get("master_status"),
                    "chat_request_id": data_dict.get(
                        "chat_request_id"
                    ),
                },
            )
        else:
            self._store.complete_idempotency(
                device_id=principal.device_id,
                idempotency_key=idempotency_key,
                status_code=status,
                response_json=json.dumps(
                    envelope, separators=(",", ":"), sort_keys=True
                ),
                now=now,
            )
        return status, envelope

    def _chat_cache_get(
        self,
        device_id: str,
        idempotency_key: str,
    ) -> dict[str, object] | None:
        now = self._clock()
        with self._chat_cache_lock:
            entry = self._chat_cache.get(
                (device_id, idempotency_key)
            )
            if entry is None:
                return None
            expires_at, data = entry
            if expires_at <= now:
                self._chat_cache.pop(
                    (device_id, idempotency_key), None
                )
                return None
            return dict(data)

    def _chat_cache_put(
        self,
        device_id: str,
        idempotency_key: str,
        data: dict[str, object],
    ) -> None:
        now = self._clock()
        with self._chat_cache_lock:
            expired = [
                key
                for key, (expires_at, _) in self._chat_cache.items()
                if expires_at <= now
            ]
            for key in expired:
                self._chat_cache.pop(key, None)
            if len(self._chat_cache) >= 256:
                oldest = min(
                    self._chat_cache,
                    key=lambda key: self._chat_cache[key][0],
                )
                self._chat_cache.pop(oldest, None)
            self._chat_cache[(device_id, idempotency_key)] = (
                now + timedelta(minutes=10),
                dict(data),
            )

    def _prepare_action(
        self,
        *,
        route: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> tuple[
        str, ApkScope, ApiPayload, str | None, dict[str, object]
    ]:
        if route == "status":
            return (
                API_APK_STATUS_READ,
                ApkScope.STATUS_READ,
                ApiPayload(),
                None,
                {},
            )
        if route == "approvals":
            return (
                API_APK_APPROVAL_READ,
                ApkScope.APPROVAL_READ,
                ApiPayload(),
                None,
                {},
            )
        data = self._parse_body(headers, body)
        if route == "logout":
            _require_exact_keys(
                data,
                {"protocol_version", "request_id", "timestamp"},
            )
            return (
                API_APK_LOGOUT,
                ApkScope.SESSION_LOGOUT,
                ApiPayload(),
                None,
                {},
            )
        if route == "chat":
            _require_exact_keys(
                data,
                {
                    "protocol_version",
                    "request_id",
                    "timestamp",
                    "idempotency_key",
                    "text",
                },
            )
            text = _require_str(data, "text", max_chars=MAX_CHAT_CHARS)
            if not text.strip():
                raise _invalid("text must not be empty.")
            idempotency_key = _require_str(
                data, "idempotency_key", max_chars=128
            )
            _validate_request_id(idempotency_key)
            return (
                API_APK_CHAT,
                ApkScope.CHAT,
                ApiPayload(
                    parameters=(ApiParameter(name="text", value=text),)
                ),
                idempotency_key,
                {"text": text},
            )
        if route == "decision":
            match = _APPROVAL_PATH.fullmatch(path)
            assert match is not None
            approval_request_id = match.group(1)
            _require_exact_keys(
                data,
                {
                    "protocol_version",
                    "request_id",
                    "timestamp",
                    "idempotency_key",
                    "fingerprint",
                    "decision",
                    "nonce",
                    "fresh_presence",
                },
            )
            fingerprint = _require_str(
                data, "fingerprint", max_chars=64
            )
            if _FINGERPRINT_PATTERN.fullmatch(fingerprint) is None:
                raise _invalid("fingerprint is invalid.")
            decision_raw = _require_str(data, "decision", max_chars=32)
            try:
                decision = ApprovalDecisionKind(decision_raw)
            except ValueError:
                raise _invalid("decision is invalid.") from None
            nonce = _require_str(data, "nonce", max_chars=128)
            idempotency_key = _require_str(
                data, "idempotency_key", max_chars=128
            )
            _validate_request_id(idempotency_key)
            fresh_method = ""
            fresh_at = ""
            fresh_raw = data["fresh_presence"]
            if fresh_raw is not None:
                if not isinstance(fresh_raw, dict):
                    raise _invalid("fresh_presence is invalid.")
                _require_exact_keys(
                    fresh_raw, {"method", "authenticated_at"}
                )
                method_raw = _require_str(
                    fresh_raw, "method", max_chars=32
                )
                try:
                    FreshPresenceMethod(method_raw)
                except ValueError:
                    raise _invalid(
                        "fresh_presence method is invalid."
                    ) from None
                fresh_at_value = _require_str(
                    fresh_raw, "authenticated_at", max_chars=64
                )
                _parse_timestamp(fresh_at_value)
                fresh_method = method_raw
                fresh_at = fresh_at_value
            payload = ApiPayload(
                parameters=(
                    ApiParameter(
                        name="approval_request_id",
                        value=approval_request_id,
                    ),
                    ApiParameter(
                        name="fingerprint", value=fingerprint
                    ),
                    ApiParameter(name="decision", value=decision.value),
                    ApiParameter(name="nonce", value=nonce),
                    ApiParameter(
                        name="fresh_method", value=fresh_method
                    ),
                    ApiParameter(name="fresh_at", value=fresh_at),
                )
            )
            return (
                API_APK_APPROVAL_DECIDE,
                ApkScope.APPROVAL_DECIDE,
                payload,
                idempotency_key,
                {
                    "approval_request_id": approval_request_id,
                    "fingerprint": fingerprint,
                    "decision": decision.value,
                },
            )
        raise _invalid("Unknown route.")

    def _call_gateway(
        self,
        *,
        action: str,
        payload: ApiPayload,
        principal: AuthenticatedPrincipal,
        request_id: str,
        timestamp: datetime,
    ) -> tuple[int, dict[str, object]]:
        if self._gateway is None:
            raise ApkApiError(
                status=500,
                code=ApkErrorCode.INTERNAL_ERROR,
                message="Server is not fully composed.",
            )
        request = ApiRequest(
            protocol_version=PROTOCOL_VERSION,
            request_id=request_id,
            client_id=principal.device_id,
            session_id=principal.token_hash,
            timestamp=timestamp,
            action=action,
            payload=payload,
        )
        response = self._gateway.handle(request)
        if response.status is ApiStatus.SUCCESS:
            fields = {
                parameter.name: parameter.value
                for parameter in response.result
            }
            if fields.get("ok") is True:
                result = json.loads(str(fields["result_json"]))
                return 200, self._envelope(request_id, result)
            error = ApkApiError(
                status=int(fields.get("error_status") or 500),
                code=ApkErrorCode(
                    str(fields.get("error_code") or "INTERNAL_ERROR")
                ),
                message=str(
                    fields.get("error_message")
                    or "Request failed safely."
                ),
            )
            return error.status, self._error_envelope(request_id, error)

        code = response.error_code
        message = response.error_message or "Request denied."
        if code is GatewayErrorCode.AUTHENTICATION_FAILED:
            error = _unauthorized()
        elif code is GatewayErrorCode.RATE_LIMITED:
            error = ApkApiError(
                status=429,
                code=ApkErrorCode.RATE_LIMITED,
                message="Rate limit exceeded.",
            )
        elif "replay" in message.casefold():
            error = ApkApiError(
                status=409,
                code=ApkErrorCode.REPLAY_DETECTED,
                message="Request replay detected.",
            )
        elif code in (
            GatewayErrorCode.AUTHORIZATION_DENIED,
            GatewayErrorCode.POLICY_DENIED,
        ):
            error = ApkApiError(
                status=403,
                code=ApkErrorCode.FORBIDDEN,
                message="Request denied by policy.",
            )
        elif code is GatewayErrorCode.INVALID_REQUEST:
            error = _invalid(message)
        else:
            error = ApkApiError(
                status=500,
                code=ApkErrorCode.INTERNAL_ERROR,
                message="Internal server error.",
            )
        return error.status, self._error_envelope(request_id, error)

    # -- parsing / validation -------------------------------------------------

    def _parse_body(
        self,
        headers: Mapping[str, str],
        body: bytes,
    ) -> dict[str, object]:
        content_type = headers.get("content-type", "")
        normalized = content_type.strip().casefold()
        if normalized not in (
            "application/json",
            "application/json; charset=utf-8",
            "application/json;charset=utf-8",
        ):
            raise ApkApiError(
                status=415,
                code=ApkErrorCode.UNSUPPORTED_MEDIA_TYPE,
                message="Content-Type must be application/json.",
            )
        if not body:
            raise _invalid("Request body is required.")
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            raise _invalid("Request body must be UTF-8 JSON.") from None
        try:
            parsed = json.loads(
                text, object_pairs_hook=_reject_duplicate_keys
            )
        except (json.JSONDecodeError, ValueError):
            raise _invalid("Request body is not valid JSON.") from None
        if not isinstance(parsed, dict):
            raise _invalid("Request body must be a JSON object.")
        return parsed

    def _validate_envelope_fields(
        self,
        data: dict[str, object],
    ) -> str:
        if data.get("protocol_version") != PROTOCOL_VERSION:
            raise _invalid("Unsupported protocol version.")
        request_id = data.get("request_id")
        if not isinstance(request_id, str):
            raise _invalid("request_id is required.")
        _validate_request_id(request_id)
        timestamp_raw = data.get("timestamp")
        if not isinstance(timestamp_raw, str):
            raise _invalid("timestamp is required.")
        timestamp = _parse_timestamp(timestamp_raw)
        self._validate_timestamp_window(timestamp)
        return request_id

    def _validate_timestamp_window(self, timestamp: datetime) -> None:
        now = self._clock()
        if timestamp < now - timedelta(minutes=5) or timestamp > (
            now + timedelta(seconds=60)
        ):
            raise _invalid(
                "Request timestamp is outside the accepted window."
            )

    def _envelope(
        self,
        request_id: str,
        data: dict[str, object],
    ) -> dict[str, object]:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "request_id": request_id,
            "timestamp": self._clock().isoformat(),
            "data": data,
        }

    def _error_envelope(
        self,
        request_id: str,
        error: ApkApiError,
    ) -> dict[str, object]:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "request_id": request_id,
            "timestamp": self._clock().isoformat(),
            "error": {
                "code": error.code.value,
                "message": error.message,
            },
        }


class _ToolHandler:
    """Adapt a dict-returning handler to gateway scalar parameters.

    Expected ApkApiErrors are encoded as outcome parameters so their
    status/code survive the gateway; unexpected exceptions propagate
    and the gateway fails closed with a generic internal error.
    """

    def __init__(
        self,
        handler: Callable[
            [ApiPayload, ApiToolContext], dict[str, object]
        ],
    ) -> None:
        self._handler = handler

    def execute(
        self,
        payload: ApiPayload,
        *,
        context: ApiToolContext,
    ) -> tuple[ApiParameter, ...]:
        try:
            result = self._handler(payload, context)
        except ApkApiError as error:
            return (
                ApiParameter(name="ok", value=False),
                ApiParameter(name="error_status", value=error.status),
                ApiParameter(
                    name="error_code", value=error.code.value
                ),
                ApiParameter(
                    name="error_message", value=error.message
                ),
                ApiParameter(name="result_json", value="{}"),
            )
        return (
            ApiParameter(name="ok", value=True),
            ApiParameter(name="error_status", value=200),
            ApiParameter(name="error_code", value=""),
            ApiParameter(name="error_message", value=""),
            ApiParameter(
                name="result_json",
                value=json.dumps(
                    result, separators=(",", ":"), sort_keys=True
                ),
            ),
        )


def _is_loopback(client_ip: str) -> bool:
    try:
        return ipaddress.ip_address(client_ip).is_loopback
    except ValueError:
        return False


def _payload_fields(payload: ApiPayload) -> dict[str, object]:
    return {
        parameter.name: parameter.value
        for parameter in payload.parameters
    }


def _reject_duplicate_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _require_exact_keys(
    data: Mapping[str, object],
    expected: set[str],
) -> None:
    if set(data.keys()) != expected:
        raise _invalid("Request fields are invalid.")


def _require_str(
    data: Mapping[str, object],
    key: str,
    *,
    max_chars: int,
) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise _invalid(f"{key} is required.")
    if len(value) > max_chars:
        raise _invalid(f"{key} is too long.")
    return value


def _validate_request_id(request_id: str) -> None:
    if _REQUEST_ID_PATTERN.fullmatch(request_id) is None:
        raise _invalid("request_id is invalid.")


def _parse_timestamp(value: str) -> datetime:
    if not value or len(value) > 64:
        raise _invalid("timestamp is invalid.")
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        raise _invalid("timestamp is invalid.") from None
    if parsed.tzinfo is None:
        raise _invalid("timestamp must include a timezone.")
    return parsed.astimezone(UTC)
