"""Subfase 2A APK JSON API integration tests.

The provider below is a clearly test-only fixture injected through
the normal provider registry; no real provider is contacted.
"""

import itertools
import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from agents.capabilities import CapabilityRisk
from home_server.apk_store import sanitize_audit_details
from home_server.runtime import (
    ApkServerRuntime,
    ServerSettings,
    build_runtime,
)
from interfaces.orchestration import (
    AIRole,
    ProviderIdentity,
    ProviderStatus,
)
from interfaces.provider import AIRequest, AIResponse
from interfaces.registry import ProviderRegistration
from security.privilege.contracts import (
    PrivilegeLevel,
    PrivilegeRequest,
    PrivilegeScopeItem,
)

NOW = datetime(2026, 12, 26, 2, 0, tzinfo=UTC)
IP = "192.168.1.50"


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


class FixtureProvider:
    """Test-only provider fixture; never used in production."""

    name = "test-provider"

    def __init__(self, counter: list[int]) -> None:
        self._counter = counter

    def generate(self, request: AIRequest) -> AIResponse:
        self._counter[0] += 1
        return AIResponse(
            provider=self.name,
            model="test-model",
            content=f"jawaban uji {self._counter[0]}",
        )


def _test_registration(counter: list[int]) -> ProviderRegistration:
    return ProviderRegistration(
        identity=ProviderIdentity(
            provider_id="test-provider",
            provider_type="test_fixture",
            display_name="Test Provider",
            roles=frozenset({AIRole.GENERAL}),
            capabilities=frozenset({"text.generate"}),
            status=ProviderStatus.ACTIVE,
        ),
        factory=lambda: FixtureProvider(counter),
    )


class Client:
    def __init__(self, runtime: ApkServerRuntime, clock: Clock) -> None:
        self.runtime = runtime
        self.clock = clock
        self.counter: Iterator[int] = itertools.count(1)
        self.token: str | None = None
        self.refresh_token: str | None = None
        self.device_id: str | None = None

    def request_id(self) -> str:
        return f"req-{next(self.counter):08d}"

    def call(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        token: str | None = None,
        headers: dict[str, str] | None = None,
        raw_body: bytes | None = None,
    ) -> tuple[int, dict[str, Any]]:
        effective_headers = {"content-type": "application/json"}
        effective_token = token if token is not None else self.token
        if effective_token:
            effective_headers["authorization"] = (
                f"Bearer {effective_token}"
            )
        if method == "GET":
            effective_headers["x-request-id"] = self.request_id()
            effective_headers["x-protocol-version"] = "1.0"
            effective_headers["x-timestamp"] = (
                self.clock.now.isoformat()
            )
        if headers:
            effective_headers.update(headers)
        payload = raw_body if raw_body is not None else b""
        if body is not None:
            body.setdefault("protocol_version", "1.0")
            body.setdefault("request_id", self.request_id())
            body.setdefault("timestamp", self.clock.now.isoformat())
            payload = json.dumps(body).encode()
        return self.runtime.api.handle(
            method=method,
            path=path,
            headers=effective_headers,
            body=payload,
            client_ip=IP,
        )

    def pair(self) -> None:
        code, _ = self.runtime.auth.create_pairing_code()
        status, envelope = self.call(
            "POST",
            "/v1/pairing/redeem",
            {
                "pairing_code": code,
                "device_name": "HP Akbar",
                "app_version": "1.0.0",
            },
            token="",
        )
        assert status == 200, envelope
        self.token = envelope["data"]["access_token"]
        self.refresh_token = envelope["data"]["refresh_token"]
        self.device_id = envelope["data"]["device_id"]


def _runtime(
    tmp_path: Path,
    clock: Clock,
    *,
    with_provider: bool = True,
) -> tuple[ApkServerRuntime, list[int]]:
    counter = [0]
    runtime = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(provider_mode="none"),
        provider_registrations=(
            (_test_registration(counter),) if with_provider else ()
        ),
        clock=clock,
    )
    return runtime, counter


def _inject_approval(
    runtime: ApkServerRuntime,
    clock: Clock,
    *,
    request_id: str = "approval-req-1",
    controller_id: str = "system:master-ai",
) -> PrivilegeRequest:
    request = PrivilegeRequest(
        protocol_version="1.0",
        request_id=request_id,
        agent_id="agent-local",
        controller_id=controller_id,
        tool_id="tool.sensitive.execute",
        requested_capability="tool.sensitive.execute",
        risk_level=CapabilityRisk.HIGH,
        privilege_level=PrivilegeLevel.ADMIN,
        reason="Uji persetujuan",
        target="local",
        action_description="Tindakan uji tanpa eksekusi OS",
        scope=(PrivilegeScopeItem(name="mode", value="test"),),
        created_at=clock.now,
        expires_at=clock.now + timedelta(minutes=10),
        approval_required=True,
    )
    runtime.privilege_states.create(request, now=clock.now)
    runtime.privilege_inbox.notify_pending(request)
    return request


def test_full_flow_pair_status_chat_approval_logout(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, counter = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    try:
        client.pair()

        status, envelope = client.call("GET", "/v1/status")
        assert status == 200
        assert envelope["data"]["provider_available"] is True
        assert envelope["data"]["device_status"] == "authorized"
        assert envelope["data"]["os_execution_enabled"] is False

        chat_body = {"idempotency_key": "idem-chat-0001", "text": "halo"}
        status, envelope = client.call("POST", "/v1/chat", chat_body)
        assert status == 200, envelope
        assert envelope["data"]["text"] == "jawaban uji 1"
        assert counter[0] == 1

        # Idempotent retry: identical body (same request_id and
        # idempotency key) returns the stored response, no 2nd call.
        status, envelope = client.call(
            "POST", "/v1/chat", dict(chat_body)
        )
        assert status == 200
        assert envelope["data"]["text"] == "jawaban uji 1"
        assert counter[0] == 1

        # Same key, different body: conflict.
        status, _ = client.call(
            "POST",
            "/v1/chat",
            {"idempotency_key": "idem-chat-0001", "text": "beda"},
        )
        assert status == 409

        _inject_approval(runtime, clock)
        status, envelope = client.call("GET", "/v1/approvals")
        assert status == 200, envelope
        assert envelope["data"]["pending_count"] == 1
        pending = envelope["data"]["pending"][0]
        assert pending["can_decide"] is True

        # allow_once without fresh presence is denied.
        status, envelope = client.call(
            "POST",
            "/v1/approvals/approval-req-1/decision",
            {
                "idempotency_key": "idem-decision-01",
                "fingerprint": pending["fingerprint"],
                "decision": "allow_once",
                "nonce": pending["nonce"],
                "fresh_presence": None,
            },
        )
        assert status == 403

        # Fresh list issues a new nonce; decide with fresh presence.
        status, envelope = client.call("GET", "/v1/approvals")
        pending = envelope["data"]["pending"][0]
        decision_body = {
            "idempotency_key": "idem-decision-02",
            "fingerprint": pending["fingerprint"],
            "decision": "allow_once",
            "nonce": pending["nonce"],
            "fresh_presence": {
                "method": "biometric",
                "authenticated_at": clock.now.isoformat(),
            },
        }
        status, envelope = client.call(
            "POST",
            "/v1/approvals/approval-req-1/decision",
            decision_body,
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "approved"
        # Identical retry returns stored decision; nonce not reused.
        status, envelope = client.call(
            "POST",
            "/v1/approvals/approval-req-1/decision",
            dict(decision_body),
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "approved"
        assert envelope["data"]["execution_started"] is False
        assert envelope["data"]["os_execution_enabled"] is False

        status, envelope = client.call("POST", "/v1/auth/logout", {})
        assert status == 200
        status, _ = client.call("GET", "/v1/status")
        assert status == 401

        valid, _ = runtime.store.verify_audit_chain()
        assert valid is True
        audit_text = repr(runtime.store.audit_events(limit=200))
        assert "halo" not in audit_text
        assert client.token is not None
        assert client.token not in audit_text
    finally:
        runtime.close()


def test_provider_unavailable_is_honest(tmp_path: Path) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock, with_provider=False)
    client = Client(runtime, clock)
    try:
        client.pair()
        status, envelope = client.call("GET", "/v1/status")
        assert status == 200
        assert envelope["data"]["provider_available"] is False
        assert envelope["data"]["provider_status"] == "unavailable"

        status, envelope = client.call(
            "POST",
            "/v1/chat",
            {"idempotency_key": "idem-chat-0001", "text": "halo"},
        )
        assert status == 503
        assert envelope["error"]["code"] == "PROVIDER_UNAVAILABLE"
    finally:
        runtime.close()


def test_approval_deny_self_approval_and_fingerprint(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    try:
        client.pair()
        assert client.device_id is not None
        _inject_approval(
            runtime,
            clock,
            request_id="approval-self-1",
            controller_id=client.device_id,
        )
        status, envelope = client.call("GET", "/v1/approvals")
        pending = envelope["data"]["pending"][0]
        assert pending["can_decide"] is False
        status, _ = client.call(
            "POST",
            "/v1/approvals/approval-self-1/decision",
            {
                "idempotency_key": "idem-self-00001",
                "fingerprint": pending["fingerprint"],
                "decision": "allow_once",
                "nonce": pending["nonce"],
                "fresh_presence": {
                    "method": "pin",
                    "authenticated_at": clock.now.isoformat(),
                },
            },
        )
        assert status == 403

        _inject_approval(runtime, clock, request_id="approval-req-2")
        status, envelope = client.call("GET", "/v1/approvals")
        by_id = {
            item["request_id"]: item
            for item in envelope["data"]["pending"]
        }
        pending2 = by_id["approval-req-2"]
        # Wrong fingerprint denied; deny needs no fresh presence.
        status, _ = client.call(
            "POST",
            "/v1/approvals/approval-req-2/decision",
            {
                "idempotency_key": "idem-deny-00001",
                "fingerprint": "0" * 64,
                "decision": "deny",
                "nonce": pending2["nonce"],
                "fresh_presence": None,
            },
        )
        assert status == 403
        status, envelope = client.call("GET", "/v1/approvals")
        by_id = {
            item["request_id"]: item
            for item in envelope["data"]["pending"]
        }
        pending2 = by_id["approval-req-2"]
        status, envelope = client.call(
            "POST",
            "/v1/approvals/approval-req-2/decision",
            {
                "idempotency_key": "idem-deny-00002",
                "fingerprint": pending2["fingerprint"],
                "decision": "deny",
                "nonce": pending2["nonce"],
                "fresh_presence": None,
            },
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "denied"

        # Stale fresh presence denied on a third request.
        _inject_approval(runtime, clock, request_id="approval-req-3")
        status, envelope = client.call("GET", "/v1/approvals")
        by_id = {
            item["request_id"]: item
            for item in envelope["data"]["pending"]
        }
        pending3 = by_id["approval-req-3"]
        status, _ = client.call(
            "POST",
            "/v1/approvals/approval-req-3/decision",
            {
                "idempotency_key": "idem-stale-0001",
                "fingerprint": pending3["fingerprint"],
                "decision": "allow_once",
                "nonce": pending3["nonce"],
                "fresh_presence": {
                    "method": "biometric",
                    "authenticated_at": (
                        clock.now - timedelta(minutes=10)
                    ).isoformat(),
                },
            },
        )
        assert status == 403
    finally:
        runtime.close()


def test_malformed_oversize_replay_and_auth_errors(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    try:
        client.pair()

        status, _ = client.call(
            "POST", "/v1/chat", raw_body=b"{not json"
        )
        assert status == 400

        status, _ = client.call(
            "POST",
            "/v1/chat",
            raw_body=b'{"protocol_version":"1.0","protocol_version":"1.0"}',
        )
        assert status == 400

        status, _ = client.call(
            "POST",
            "/v1/chat",
            {"idempotency_key": "idem-x-0000001", "text": "halo"},
            headers={"content-type": "text/plain"},
        )
        assert status == 415

        status, _ = client.call(
            "POST", "/v1/chat", raw_body=b"x" * 70_000
        )
        assert status == 413

        status, _ = client.call(
            "POST",
            "/v1/chat",
            {
                "idempotency_key": "idem-x-0000002",
                "text": "halo",
                "unexpected": True,
            },
        )
        assert status == 400

        status, _ = client.call(
            "GET", "/v1/status", token="alcyone_at_invalid-token"
        )
        assert status == 401

        status, _ = client.call("GET", "/v1/unknown")
        assert status == 404
        status, _ = client.call("GET", "/v1/chat")
        assert status == 405

        # Replay: same request_id twice on an authenticated route.
        fixed = {
            "protocol_version": "1.0",
            "request_id": "req-replay-001",
            "timestamp": clock.now.isoformat(),
        }
        status, _ = client.call("POST", "/v1/auth/logout", dict(fixed))
        assert status == 200
        # Re-pair, then replay a status request ID.
        client.pair()
        headers = {
            "x-request-id": "req-replay-002",
            "x-protocol-version": "1.0",
            "x-timestamp": clock.now.isoformat(),
        }
        status, _ = client.call(
            "GET", "/v1/status", headers=headers
        )
        assert status == 200
        status, envelope = client.call(
            "GET", "/v1/status", headers=headers
        )
        assert status == 409
        assert envelope["error"]["code"] == "REPLAY_DETECTED"

        # Stale timestamp rejected.
        status, _ = client.call(
            "POST",
            "/v1/chat",
            {
                "idempotency_key": "idem-stale-ts1",
                "text": "halo",
                "timestamp": (
                    clock.now - timedelta(hours=1)
                ).isoformat(),
            },
        )
        assert status == 400

        # Secret-bearing chat is not sent to the provider.
        status, _ = client.call(
            "POST",
            "/v1/chat",
            {
                "idempotency_key": "idem-secret-001",
                "text": "api_key=supersecretvalue123",
            },
        )
        assert status == 400
    finally:
        runtime.close()


def test_refresh_via_api_and_revoke(tmp_path: Path) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    try:
        client.pair()
        status, envelope = client.call(
            "POST",
            "/v1/auth/refresh",
            {"refresh_token": client.refresh_token},
            token="",
        )
        assert status == 200
        client.token = envelope["data"]["access_token"]
        status, _ = client.call("GET", "/v1/status")
        assert status == 200

        assert client.device_id is not None
        assert runtime.auth.revoke_device(client.device_id)
        status, _ = client.call("GET", "/v1/status")
        assert status == 401
    finally:
        runtime.close()


def test_approval_revoke_after_allow_once(tmp_path: Path) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    try:
        client.pair()
        _inject_approval(runtime, clock, request_id="approval-revoke-1")
        status, envelope = client.call("GET", "/v1/approvals")
        pending = envelope["data"]["pending"][0]
        status, envelope = client.call(
            "POST",
            "/v1/approvals/approval-revoke-1/decision",
            {
                "idempotency_key": "idem-allow-0001",
                "fingerprint": pending["fingerprint"],
                "decision": "allow_once",
                "nonce": pending["nonce"],
                "fresh_presence": {
                    "method": "biometric",
                    "authenticated_at": clock.now.isoformat(),
                },
            },
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "approved"

        # Approved request remains listed so it can be revoked.
        status, envelope = client.call("GET", "/v1/approvals")
        assert status == 200
        actionable = envelope["data"]["pending"]
        assert len(actionable) == 1
        assert actionable[0]["status"] == "approved"

        status, envelope = client.call(
            "POST",
            "/v1/approvals/approval-revoke-1/decision",
            {
                "idempotency_key": "idem-revoke-001",
                "fingerprint": actionable[0]["fingerprint"],
                "decision": "revoke",
                "nonce": actionable[0]["nonce"],
                "fresh_presence": {
                    "method": "pin",
                    "authenticated_at": clock.now.isoformat(),
                },
            },
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "revoked"
        assert envelope["data"]["execution_started"] is False

        status, envelope = client.call("GET", "/v1/approvals")
        assert envelope["data"]["pending_count"] == 0
    finally:
        runtime.close()


# -- Security-review regressions --


def _pair_via_runtime(runtime: ApkServerRuntime, clock: Clock) -> Client:
    client = Client(runtime, clock)
    client.pair()
    return client


def test_m3_auth_failure_audit_flood_is_sampled(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    try:
        for index in range(50):
            status, _ = runtime.api.handle(
                method="GET",
                path="/v1/status",
                headers={
                    "authorization": "Bearer alcyone_at_invalid",
                    "x-request-id": f"req-flood-{index:04d}",
                    "x-protocol-version": "1.0",
                    "x-timestamp": clock.now.isoformat(),
                },
                body=b"",
                client_ip=IP,
            )
            assert status == 401
        failures = [
            event
            for event in runtime.store.audit_events(limit=200)
            if event.event_type == "auth_failed"
        ]
        assert len(failures) <= 3
    finally:
        runtime.close()


def test_h4_producer_persists_across_restart_and_decides(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    client = _pair_via_runtime(runtime, clock)
    created = runtime.create_local_approval_request(
        reason="Perawatan terjadwal",
        action_description="Minta persetujuan perawatan lokal",
    )
    request_id = str(created["request_id"])
    assert created["os_execution_enabled"] is False
    token = client.token
    runtime.close()

    runtime, _ = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    client.counter = iter(range(100, 200))
    client.token = token
    try:
        status, envelope = client.call("GET", "/v1/approvals")
        assert status == 200, envelope
        assert envelope["data"]["pending_count"] == 1
        assert (
            envelope["data"]["fresh_presence_asserted_by_client"]
            is True
        )
        pending = envelope["data"]["pending"][0]
        assert pending["request_id"] == request_id
        assert pending["origin"] == "local-system"
        assert pending["can_decide"] is True
        # pending_count consistent between status and list.
        status, envelope = client.call("GET", "/v1/status")
        assert envelope["data"]["pending_approval_count"] == 1
        assert "certificate_fingerprint_sha256" not in envelope["data"]

        status, envelope = client.call(
            "POST",
            f"/v1/approvals/{request_id}/decision",
            {
                "idempotency_key": "idem-prod-00001",
                "fingerprint": pending["fingerprint"],
                "decision": "allow_once",
                "nonce": pending["nonce"],
                "fresh_presence": {
                    "method": "biometric",
                    "authenticated_at": clock.now.isoformat(),
                },
            },
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "approved"
        assert envelope["data"]["execution_started"] is False
    finally:
        runtime.close()

    # Approved binding survives another restart and can be revoked.
    runtime, _ = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    client.counter = iter(range(200, 300))
    client.token = token
    try:
        status, envelope = client.call("GET", "/v1/approvals")
        assert envelope["data"]["pending_count"] == 1
        pending = envelope["data"]["pending"][0]
        assert pending["status"] == "approved"
        status, envelope = client.call(
            "POST",
            f"/v1/approvals/{request_id}/decision",
            {
                "idempotency_key": "idem-prod-00002",
                "fingerprint": pending["fingerprint"],
                "decision": "revoke",
                "nonce": pending["nonce"],
                "fresh_presence": {
                    "method": "pin",
                    "authenticated_at": clock.now.isoformat(),
                },
            },
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "revoked"
    finally:
        runtime.close()


def test_h4_orphan_decision_does_not_block_new_request(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    try:
        client = _pair_via_runtime(runtime, clock)
        created = runtime.create_local_approval_request(
            reason="Uji orphan",
            action_description="Keputusan yatim tidak memblokir",
        )
        request_id = str(created["request_id"])
        # Simulate an orphan decision row from an older build.
        runtime.store.record_approval_decision(
            approval_request_id=request_id,
            fingerprint=str(created["fingerprint"]),
            device_id="device-ghost",
            decision="deny",
            resulting_status="denied",
            now=clock.now,
        )
        status, envelope = client.call("GET", "/v1/approvals")
        assert status == 200
        pending = envelope["data"]["pending"][0]
        status, envelope = client.call(
            "POST",
            f"/v1/approvals/{request_id}/decision",
            {
                "idempotency_key": "idem-orphan-001",
                "fingerprint": pending["fingerprint"],
                "decision": "deny",
                "nonce": pending["nonce"],
                "fresh_presence": None,
            },
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "denied"
    finally:
        runtime.close()


def test_m6_nonce_relist_and_concurrent_decide_race(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    try:
        client = _pair_via_runtime(runtime, clock)
        _inject_approval(runtime, clock, request_id="approval-race-1")
        # Injected directly into state/inbox: persist via sync path
        # is exercised by list; two lists issue two valid nonces.
        _, first = client.call("GET", "/v1/approvals")
        _, second = client.call("GET", "/v1/approvals")
        first_pending = first["data"]["pending"][0]
        second_pending = second["data"]["pending"][0]
        assert first_pending["nonce"] != second_pending["nonce"]

        results: list[int] = []

        def decide(nonce: str, key: str) -> None:
            thread_client = Client(runtime, clock)
            thread_client.token = client.token
            status, _ = thread_client.call(
                "POST",
                "/v1/approvals/approval-race-1/decision",
                {
                    "idempotency_key": key,
                    "fingerprint": first_pending["fingerprint"],
                    "decision": "deny",
                    "nonce": nonce,
                    "fresh_presence": None,
                },
            )
            results.append(status)

        threads = [
            threading.Thread(
                target=decide,
                args=(first_pending["nonce"], "idem-race-00001"),
            ),
            threading.Thread(
                target=decide,
                args=(second_pending["nonce"], "idem-race-00002"),
            ),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert sorted(results) == [200, 409]
        decision = runtime.store.get_approval_decision(
            "approval-race-1"
        )
        assert decision is not None
        assert decision.decision == "deny"
    finally:
        runtime.close()


def test_low_self_deny_allowed_self_allow_forbidden(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    try:
        client = _pair_via_runtime(runtime, clock)
        assert client.device_id is not None
        _inject_approval(
            runtime,
            clock,
            request_id="approval-self-deny",
            controller_id=client.device_id,
        )
        _, envelope = client.call("GET", "/v1/approvals")
        pending = envelope["data"]["pending"][0]
        assert pending["can_decide"] is False
        assert pending["can_deny"] is True
        status, envelope = client.call(
            "POST",
            "/v1/approvals/approval-self-deny/decision",
            {
                "idempotency_key": "idem-selfdeny-1",
                "fingerprint": pending["fingerprint"],
                "decision": "deny",
                "nonce": pending["nonce"],
                "fresh_presence": None,
            },
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "denied"
    finally:
        runtime.close()


def test_m1_m2_chat_retry_semantic_and_no_plaintext_db(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, counter = _runtime(tmp_path, clock)
    client = _pair_via_runtime(runtime, clock)
    status, envelope = client.call(
        "POST",
        "/v1/chat",
        {"idempotency_key": "idem-chat-retry", "text": "halo"},
    )
    assert status == 200
    assert envelope["data"]["text"] == "jawaban uji 1"

    # Realistic retry: new request_id and a later timestamp.
    clock.now += timedelta(seconds=60)
    status, envelope = client.call(
        "POST",
        "/v1/chat",
        {"idempotency_key": "idem-chat-retry", "text": "halo"},
    )
    assert status == 200, envelope
    assert envelope["data"]["text"] == "jawaban uji 1"
    assert counter[0] == 1

    # Answer text is not stored in the database or WAL.
    db_path = tmp_path / "alcyone-server.db"
    raw = db_path.read_bytes()
    wal = Path(f"{db_path}-wal")
    if wal.exists():
        raw += wal.read_bytes()
    assert b"jawaban uji 1" not in raw
    assert client.device_id is not None
    record = runtime.store.get_idempotency(
        device_id=client.device_id,
        idempotency_key="idem-chat-retry",
        now=clock.now,
    )
    assert record is not None
    assert record.response_json is None
    assert record.response_hash
    token = client.token
    runtime.close()

    # After restart the in-memory copy is gone: honest 409, and the
    # provider is not called again for the same key.
    runtime, counter2 = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    client.counter = iter(range(100, 200))
    client.token = token
    try:
        status, envelope = client.call(
            "POST",
            "/v1/chat",
            {"idempotency_key": "idem-chat-retry", "text": "halo"},
        )
        assert status == 409
        assert "not retained" in envelope["error"]["message"]
        assert counter2[0] == 0
        # A new key sends again normally.
        status, envelope = client.call(
            "POST",
            "/v1/chat",
            {"idempotency_key": "idem-chat-newkey", "text": "halo"},
        )
        assert status == 200
        assert counter2[0] == 1
    finally:
        runtime.close()


def test_m1_error_not_cached_and_decision_retry_new_nonce(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock, with_provider=False)
    try:
        client = _pair_via_runtime(runtime, clock)
        for _ in range(2):
            status, envelope = client.call(
                "POST",
                "/v1/chat",
                {"idempotency_key": "idem-err-000001", "text": "halo"},
            )
            # Re-executed each time, never a cached 409/conflict.
            assert status == 503
            assert envelope["error"]["code"] == "PROVIDER_UNAVAILABLE"
    finally:
        runtime.close()

    clock = Clock()
    runtime, _ = _runtime(tmp_path / "second", clock)
    try:
        client = _pair_via_runtime(runtime, clock)
        created = runtime.create_local_approval_request(
            reason="Uji retry",
            action_description="Retry keputusan nonce baru",
        )
        request_id = str(created["request_id"])
        _, envelope = client.call("GET", "/v1/approvals")
        pending = envelope["data"]["pending"][0]
        body = {
            "idempotency_key": "idem-dec-retry1",
            "fingerprint": pending["fingerprint"],
            "decision": "allow_once",
            "nonce": pending["nonce"],
            "fresh_presence": {
                "method": "biometric",
                "authenticated_at": clock.now.isoformat(),
            },
        }
        status, envelope = client.call(
            "POST", f"/v1/approvals/{request_id}/decision", body
        )
        assert status == 200, envelope
        # Retry with new request_id/timestamp/nonce/fresh presence.
        clock.now += timedelta(seconds=30)
        _, envelope = client.call("GET", "/v1/approvals")
        pending = envelope["data"]["pending"][0]
        status, envelope = client.call(
            "POST",
            f"/v1/approvals/{request_id}/decision",
            {
                "idempotency_key": "idem-dec-retry1",
                "fingerprint": pending["fingerprint"],
                "decision": "allow_once",
                "nonce": pending["nonce"],
                "fresh_presence": {
                    "method": "pin",
                    "authenticated_at": clock.now.isoformat(),
                },
            },
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "approved"
    finally:
        runtime.close()


def test_low_healthz_loopback_only_and_audit_sanitize(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    try:
        status, _ = runtime.api.handle(
            method="GET",
            path="/healthz",
            headers={},
            body=b"",
            client_ip=IP,
        )
        assert status == 404
        status, envelope = runtime.api.handle(
            method="GET",
            path="/healthz",
            headers={},
            body=b"",
            client_ip="127.0.0.1",
        )
        assert status == 200
        assert envelope["data"] == {"status": "ok"}
    finally:
        runtime.close()

    clean = sanitize_audit_details(
        {"note": "Bearer alcyone_at_secretvalue api_key=xyz123"}
    )
    assert "secretvalue" not in str(clean)
    assert "xyz123" not in str(clean)


def _db_counts(runtime: ApkServerRuntime) -> tuple[int, int]:
    with runtime.store.read() as conn:
        replay = conn.execute(
            "SELECT COUNT(*) FROM request_replay"
        ).fetchone()[0]
        audit = conn.execute(
            "SELECT COUNT(*) FROM audit_events"
        ).fetchone()[0]
    return int(replay), int(audit)


def test_authenticated_status_flood_rate_limited(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    try:
        client.pair()
        statuses = []
        snapshot = None
        for index in range(300):
            status, _ = client.call("GET", "/v1/status")
            statuses.append(status)
            if index == 149:
                snapshot = _db_counts(runtime)
        assert statuses.count(200) == 120
        assert statuses.count(429) == 180
        # Replay rows and audit events stop growing once the
        # per-device limiter engages (before replay claim).
        assert snapshot is not None
        assert _db_counts(runtime) == snapshot
    finally:
        runtime.close()


def test_scope_denied_flood_sampled_and_rate_limited(
    tmp_path: Path,
) -> None:
    from home_server.apk_contracts import SCOPE_PRESETS

    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    try:
        code, _ = runtime.auth.create_pairing_code(
            scopes=SCOPE_PRESETS["chat"]
        )
        status, envelope = client.call(
            "POST",
            "/v1/pairing/redeem",
            {
                "pairing_code": code,
                "device_name": "HP",
                "app_version": "1.0.0",
            },
            token="",
        )
        assert status == 200, envelope
        client.token = envelope["data"]["access_token"]
        statuses = []
        snapshot = None
        for index in range(200):
            status, _ = client.call("GET", "/v1/approvals")
            statuses.append(status)
            if index == 149:
                snapshot = _db_counts(runtime)
        assert statuses.count(403) == 120
        assert statuses.count(429) == 80
        scope_denied = [
            event
            for event in runtime.store.audit_events(limit=500)
            if event.event_type == "scope_denied"
        ]
        assert len(scope_denied) <= 3
        assert snapshot is not None
        assert _db_counts(runtime) == snapshot
    finally:
        runtime.close()


def test_chat_oversize_response_not_cached(tmp_path: Path) -> None:
    clock = Clock()
    counter = [0]

    class OversizeThenNormalProvider:
        name = "test-provider"

        def generate(self, request: AIRequest) -> AIResponse:
            counter[0] += 1
            content = (
                "x" * 300_000
                if counter[0] == 1
                else "jawaban normal"
            )
            return AIResponse(
                provider=self.name,
                model="test-model",
                content=content,
            )

    registration = ProviderRegistration(
        identity=ProviderIdentity(
            provider_id="test-provider",
            provider_type="test_fixture",
            display_name="Test Provider",
            roles=frozenset({AIRole.GENERAL}),
            capabilities=frozenset({"text.generate"}),
            status=ProviderStatus.ACTIVE,
        ),
        factory=OversizeThenNormalProvider,
    )
    runtime = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(provider_mode="none"),
        provider_registrations=(registration,),
        clock=clock,
    )
    client = Client(runtime, clock)
    try:
        client.pair()
        body = {"idempotency_key": "idem-oversize-1", "text": "halo"}
        status, _ = client.call("POST", "/v1/chat", dict(body))
        assert status == 502
        # Same idempotency key re-executes instead of replaying a
        # permanently cached oversize/500 response.
        status, envelope = client.call("POST", "/v1/chat", dict(body))
        assert status == 200, envelope
        assert envelope["data"]["text"] == "jawaban normal"
        assert counter[0] == 2
    finally:
        runtime.close()


def test_deny_with_stale_fresh_presence_succeeds(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime, _ = _runtime(tmp_path, clock)
    client = Client(runtime, clock)
    try:
        client.pair()
        _inject_approval(runtime, clock, request_id="approval-deny-1")
        status, envelope = client.call("GET", "/v1/approvals")
        assert status == 200
        pending = envelope["data"]["pending"][0]
        status, envelope = client.call(
            "POST",
            "/v1/approvals/approval-deny-1/decision",
            {
                "idempotency_key": "idem-deny-stale-1",
                "fingerprint": pending["fingerprint"],
                "decision": "deny",
                "nonce": pending["nonce"],
                "fresh_presence": {
                    "method": "biometric",
                    "authenticated_at": (
                        clock.now - timedelta(minutes=30)
                    ).isoformat(),
                },
            },
        )
        assert status == 200, envelope
        assert envelope["data"]["status"] == "denied"
    finally:
        runtime.close()
