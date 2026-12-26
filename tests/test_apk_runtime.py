"""Subfase 2A runtime composition and CLI tests."""

import importlib.util
import itertools
import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import pytest

from home_server.apk_auth import ApkAuthService
from home_server.apk_chat import ChatOnlyPlanner
from home_server.apk_store import ApkStore
from home_server.certificates import ensure_certificate
from home_server.runtime import (
    ApkServerRuntime,
    DisabledPrivilegedExecutor,
    ServerInstanceLock,
    ServerSettings,
    build_runtime,
)
from interfaces.master_ai import (
    MasterAIRequest,
    PlanStepKind,
)
from interfaces.orchestration import AIRole, ProviderIdentity
from interfaces.provider import AIRequest, AIResponse
from interfaces.registry import ProviderRegistration
from interfaces.security import (
    IdentityType,
    PermissionLevel,
    RequestIdentity,
)
from security.privilege.executor import PrivilegedExecutionError
from tests.test_apk_api import Client, _runtime
from tests.test_apk_api import Clock as ApiClock

NOW = datetime(2026, 12, 26, 2, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


class FixtureProvider:
    """Test-only provider fixture; never used in production."""

    name = "test-provider"

    def generate(self, request: AIRequest) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model="test-model",
            content="jawaban uji",
        )


def _registration() -> ProviderRegistration:
    return ProviderRegistration(
        identity=ProviderIdentity(
            provider_id="test-provider",
            provider_type="test_fixture",
            display_name="Test Provider",
            roles=frozenset({AIRole.GENERAL}),
            capabilities=frozenset({"text.generate"}),
        ),
        factory=FixtureProvider,
    )


def _load_cli() -> ModuleType:
    path = (
        Path(__file__).resolve().parents[1]
        / "scripts"
        / "alcyone_server.py"
    )
    spec = importlib.util.spec_from_file_location(
        "alcyone_server_cli", path
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_chat_only_planner_never_plans_tools_or_privilege() -> None:
    planner = ChatOnlyPlanner(clock=lambda: NOW)
    for text in (
        "buka youtube di pc-1",
        "admin privileged action sekarang",
        "status sistem",
        "jalankan perintah root",
        "halo, apa kabar?",
    ):
        request = MasterAIRequest(
            request_id="req-planner-01",
            conversation_id="apk:device-1",
            controller_id="device-1",
            identity=RequestIdentity(
                principal_id="device-1",
                identity_type=IdentityType.USER,
                permission_level=PermissionLevel.BASIC,
            ),
            text=text,
            created_at=NOW,
            expires_at=NOW + timedelta(seconds=45),
            session_id="family-1",
            source_channel="apk",
        )
        plan = planner.plan(request)
        assert len(plan.tasks) == 1
        assert plan.tasks[0].kind is PlanStepKind.AI_TASK
        assert plan.tasks[0].tool_id is None
        assert plan.tasks[0].requested_capabilities == frozenset()


def test_runtime_provider_unavailable_and_disabled_executor(
    tmp_path: Path,
) -> None:
    clock = Clock()
    runtime = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(provider_mode="none"),
        clock=clock,
    )
    try:
        assert runtime.provider_available() is False
        assert runtime.provider_status == "unavailable"
        assert runtime.provider_id is None
        with pytest.raises(PrivilegedExecutionError):
            DisabledPrivilegedExecutor().execute(
                request=None,  # type: ignore[arg-type]
                cancellation_requested=lambda: False,
            )
    finally:
        runtime.close()


def test_runtime_restart_persistence(tmp_path: Path) -> None:
    clock = Clock()
    runtime = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(provider_mode="none"),
        provider_registrations=(_registration(),),
        clock=clock,
    )
    code, _ = runtime.auth.create_pairing_code()
    counter = itertools.count(1)

    def call(
        rt: Any,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        headers = {"content-type": "application/json"}
        if token:
            headers["authorization"] = f"Bearer {token}"
        if method == "GET":
            headers["x-request-id"] = f"req-{next(counter):08d}"
            headers["x-protocol-version"] = "1.0"
            headers["x-timestamp"] = clock.now.isoformat()
        payload = b""
        if body is not None:
            body.setdefault("protocol_version", "1.0")
            body.setdefault("request_id", f"req-{next(counter):08d}")
            body.setdefault("timestamp", clock.now.isoformat())
            payload = json.dumps(body).encode()
        return cast(
            tuple[int, dict[str, Any]],
            rt.api.handle(
            method=method,
            path=path,
            headers=headers,
            body=payload,
                client_ip="192.168.1.50",
            ),
        )

    status, envelope = call(
        runtime,
        "POST",
        "/v1/pairing/redeem",
        {
            "pairing_code": code,
            "device_name": "HP Akbar",
            "app_version": "1.0.0",
        },
    )
    assert status == 200
    token = envelope["data"]["access_token"]
    refresh = envelope["data"]["refresh_token"]
    server_id = runtime.server_id
    runtime.close()

    reopened = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(provider_mode="none"),
        provider_registrations=(_registration(),),
        clock=clock,
    )
    try:
        assert reopened.server_id == server_id
        status, envelope = call(
            reopened, "GET", "/v1/status", token=token
        )
        assert status == 200
        status, envelope = call(
            reopened,
            "POST",
            "/v1/chat",
            {"idempotency_key": "idem-restart-01", "text": "halo"},
            token=token,
        )
        assert status == 200, envelope
        assert envelope["data"]["text"] == "jawaban uji"
        status, envelope = call(
            reopened,
            "POST",
            "/v1/auth/refresh",
            {"refresh_token": refresh},
        )
        assert status == 200
        valid, _ = reopened.store.verify_audit_chain()
        assert valid is True
    finally:
        reopened.close()


def test_audit_failure_fails_closed(tmp_path: Path) -> None:
    clock = Clock()
    runtime = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(provider_mode="none"),
        provider_registrations=(_registration(),),
        clock=clock,
    )
    try:
        code, _ = runtime.auth.create_pairing_code()
        pair = runtime.auth.redeem_pairing(
            pairing_code=code,
            device_name="HP Akbar",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip="192.168.1.50",
        )
        # Break the audit sink: authorization must deny, not allow.
        original = runtime.store.append_audit

        def failing_append_audit(**kwargs: Any) -> str:
            raise RuntimeError("audit unavailable (test)")

        runtime.store.append_audit = failing_append_audit  # type: ignore[method-assign]
        try:
            status, envelope = runtime.api.handle(
                method="GET",
                path="/v1/status",
                headers={
                    "authorization": f"Bearer {pair.access_token}",
                    "x-request-id": "req-audit-0001",
                    "x-protocol-version": "1.0",
                    "x-timestamp": clock.now.isoformat(),
                },
                body=b"",
                client_ip="192.168.1.50",
            )
        finally:
            runtime.store.append_audit = original  # type: ignore[method-assign]
        assert status != 200
        assert "data" not in envelope
    finally:
        runtime.close()


def test_cli_setup_pair_status_revoke_backup_check(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli = _load_cli()
    data_dir = str(tmp_path / "server-data")

    assert (
        cli.main(
            [
                "--data-dir",
                data_dir,
                "setup",
                "--bind",
                "192.168.1.10",
                "--port",
                "8443",
                "--provider",
                "none",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "setup complete" in out
    assert "Cert SHA-256" in out

    assert cli.main(["--data-dir", data_dir, "pair"]) == 0
    out = capsys.readouterr().out
    assert "QR payload:" in out
    payload_line = [
        line for line in out.splitlines() if line.startswith("{")
    ][0]
    payload = json.loads(payload_line)
    assert payload["type"] == "alcyone-pairing"
    assert payload["server_url"] == "https://192.168.1.10:8443"
    assert len(payload["pairing_code"].replace("-", "")) == 32
    assert len(payload["certificate_fingerprint_sha256"]) == 64

    assert cli.main(["--data-dir", data_dir, "status"]) == 0
    out = capsys.readouterr().out
    assert "Devices     : 0" in out
    assert payload["pairing_code"] not in out

    assert cli.main(["--data-dir", data_dir, "backup-check"]) == 0
    out = capsys.readouterr().out
    assert "Backup check passed" in out

    # Pair a device through the runtime, then revoke it via CLI.
    runtime = build_runtime(
        data_dir=Path(data_dir),
        settings=ServerSettings(
            bind_host="192.168.1.10", provider_mode="none"
        ),
    )
    try:
        code, _ = runtime.auth.create_pairing_code()
        pair = runtime.auth.redeem_pairing(
            pairing_code=code,
            device_name="HP Akbar",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip="192.168.1.50",
        )
        device_id = pair.device_id
    finally:
        runtime.close()

    assert (
        cli.main(
            ["--data-dir", data_dir, "revoke-device", device_id]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "Device revoked" in out

    assert cli.main(["--data-dir", data_dir, "status"]) == 0
    out = capsys.readouterr().out
    assert "revoked" in out
    assert code not in out


def test_settings_roundtrip_and_validation(tmp_path: Path) -> None:
    settings = ServerSettings(
        bind_host="192.168.1.10", port=9443, provider_mode="none"
    )
    settings.save(tmp_path)
    loaded = ServerSettings.load(tmp_path)
    assert loaded == settings
    with pytest.raises(ValueError):
        ServerSettings(bind_host="0.0.0.0")
    with pytest.raises(ValueError):
        ServerSettings(bind_host="8.8.8.8")
    with pytest.raises(ValueError):
        ServerSettings(provider_mode="telegram")


# -- Security-review regressions --


def _pair_via_runtime(runtime: ApkServerRuntime, clock: ApiClock) -> Client:
    client = Client(runtime, clock)
    client.pair()
    return client


def test_h3_rotate_recovers_mismatch_and_revokes_tokens(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli = _load_cli()
    data_dir = tmp_path / "server-data"
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "setup",
             "--bind", "192.168.1.10", "--provider", "none"]
        )
        == 0
    )
    capsys.readouterr()
    clock = ApiClock()
    runtime = build_runtime(
        data_dir=data_dir,
        settings=ServerSettings(
            bind_host="192.168.1.10", provider_mode="none"
        ),
        clock=clock,
    )
    client = _pair_via_runtime(runtime, clock)
    old_token = client.token
    assert old_token is not None
    runtime.close()

    # Break the pair: replace the key with a different one and make
    # it permissive.  Normal load must fail; rotation must recover.
    other = tmp_path / "other"
    other_info = ensure_certificate(
        other, bind_host="192.168.1.10", server_id="alcyone-other"
    )
    key_path = data_dir / "server-key.pem"
    shutil.copyfile(other_info.key_path, key_path)
    key_path.chmod(0o644)

    assert (
        cli.main(
            ["--data-dir", str(data_dir), "setup", "--rotate-cert"]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "Certificate rotated" in out
    assert "revoked" in out

    runtime = build_runtime(
        data_dir=data_dir,
        settings=ServerSettings(
            bind_host="192.168.1.10", provider_mode="none"
        ),
        clock=clock,
    )
    try:
        assert runtime.auth.authenticate(old_token) is None
        devices = runtime.auth.list_devices()
        assert devices and all(
            device.status.value == "revoked" for device in devices
        )
    finally:
        runtime.close()

    # Symlinked certificate is refused even when rotating.
    cert_path = data_dir / "server-cert.pem"
    target = tmp_path / "elsewhere.pem"
    shutil.copyfile(cert_path, target)
    cert_path.unlink()
    cert_path.symlink_to(target)
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "setup", "--rotate-cert"]
        )
        == 1
    )


def test_m7_light_admin_no_creation_and_override_coherence(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli = _load_cli()
    data_dir = tmp_path / "empty"
    assert cli.main(["--data-dir", str(data_dir), "status"]) == 1
    assert not (data_dir / "alcyone-server.db").exists()
    assert (
        cli.main(["--data-dir", str(data_dir), "backup-check"]) == 1
    )
    assert not (data_dir / "alcyone-server.db").exists()
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "revoke-device", "device-x"]
        )
        == 1
    )
    assert not (data_dir / "alcyone-server.db").exists()
    capsys.readouterr()

    assert (
        cli.main(
            ["--data-dir", str(data_dir), "setup",
             "--bind", "192.168.1.10", "--provider", "none"]
        )
        == 0
    )
    capsys.readouterr()
    # Pair refuses a deviating bind override.
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "pair",
             "--bind", "192.168.1.99"]
        )
        == 1
    )
    # Single-instance lock blocks setup while held (server running).
    with ServerInstanceLock(data_dir):
        assert (
            cli.main(["--data-dir", str(data_dir), "setup"]) == 1
        )
    capsys.readouterr()


def test_m9_scope_preset_chat_cannot_decide(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli = _load_cli()
    data_dir = tmp_path / "server-data"
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "setup",
             "--bind", "192.168.1.10", "--provider", "none"]
        )
        == 0
    )
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "pair", "--scope", "chat"]
        )
        == 0
    )
    out = capsys.readouterr().out
    payload = json.loads(
        [line for line in out.splitlines() if line.startswith("{")][0]
    )
    clock = ApiClock()
    clock.now = datetime.now(UTC)
    runtime, _ = _runtime(data_dir, clock)
    try:
        client = Client(runtime, clock)
        status, envelope = client.call(
            "POST",
            "/v1/pairing/redeem",
            {
                "pairing_code": payload["pairing_code"],
                "device_name": "HP",
                "app_version": "1.0.0",
            },
            token="",
        )
        assert status == 200, envelope
        assert "approval.decide" not in envelope["data"]["scopes"]
        assert "approval.read" not in envelope["data"]["scopes"]
        client.token = envelope["data"]["access_token"]
        status, _ = client.call("GET", "/v1/status")
        assert status == 200
        status, _ = client.call("GET", "/v1/approvals")
        assert status == 403
        status, envelope = client.call(
            "POST",
            "/v1/chat",
            {"idempotency_key": "idem-scope-001", "text": "halo"},
        )
        assert status == 200, envelope
    finally:
        runtime.close()


def test_m7_revoke_from_other_process_instance(
    tmp_path: Path,
) -> None:
    clock = ApiClock()
    runtime, _ = _runtime(tmp_path, clock)
    client = _pair_via_runtime(runtime, clock)
    other_store = ApkStore(
        tmp_path / "alcyone-server.db", clock=clock, create=False
    )
    other_store.initialize()
    try:
        assert client.device_id is not None
        assert ApkAuthService(
            other_store, clock=clock
        ).revoke_device(client.device_id)
        status, _ = client.call("GET", "/v1/status")
        assert status == 401
    finally:
        other_store.close()
        runtime.close()


def test_h4_cli_approval_request_visible_to_server(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli = _load_cli()
    data_dir = tmp_path / "server-data"
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "setup",
             "--bind", "192.168.1.10", "--provider", "none"]
        )
        == 0
    )
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "approval-request",
             "--reason", "Uji produsen",
             "--description", "Permintaan dari CLI lokal"]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "pending" in out
    clock = ApiClock()
    clock.now = datetime.now(UTC)
    runtime, _ = _runtime(data_dir, clock)
    try:
        client = _pair_via_runtime(runtime, clock)
        status, envelope = client.call("GET", "/v1/approvals")
        assert status == 200
        assert envelope["data"]["pending_count"] == 1
    finally:
        runtime.close()


def test_low_cgnat_warning_and_settings_tmp_symlink(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli = _load_cli()
    data_dir = tmp_path / "server-data"
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "setup",
             "--bind", "100.64.1.2", "--provider", "none"]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "CGNAT" in out

    target = tmp_path / "target.json"
    target.write_text("untouched")
    tmp_link = data_dir / ".server.json.tmp"
    tmp_link.symlink_to(target)
    ServerSettings(
        bind_host="100.64.1.2", provider_mode="none"
    ).save(data_dir)
    assert target.read_text() == "untouched"
    assert not tmp_link.exists()


def test_low_cli_no_traceback_on_bad_input(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli = _load_cli()
    assert (
        cli.main(
            ["--data-dir", str(tmp_path), "setup",
             "--bind", "8.8.8.8"]
        )
        == 1
    )
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert "Error:" in captured.err
    _ = datetime.now(UTC)


def test_cli_ipv6_setup_pair_backup_check(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli = _load_cli()
    data_dir = tmp_path / "server-data"
    expanded = "0:0:0:0:0:0:0:1"
    assert (
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "setup",
                "--bind",
                expanded,
                "--provider",
                "none",
            ]
        )
        == 0
    )
    capsys.readouterr()
    # Settings are canonicalized to compressed IPv6.
    assert ServerSettings.load(data_dir).bind_host == "::1"
    # Pair and backup-check accept the expanded form too.
    assert (
        cli.main(
            ["--data-dir", str(data_dir), "pair", "--bind", expanded]
        )
        == 0
    )
    out = capsys.readouterr().out
    payload = json.loads(
        [line for line in out.splitlines() if line.startswith("{")][0]
    )
    assert payload["server_url"].startswith("https://[::1]:")
    assert (
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "backup-check",
                "--bind",
                expanded,
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "Backup check passed" in out
    assert '"certificate_covers_bind": true' in out


def test_cli_setup_san_mismatch_keeps_settings(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli = _load_cli()
    data_dir = tmp_path / "server-data"
    assert (
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "setup",
                "--bind",
                "192.168.1.10",
                "--provider",
                "none",
            ]
        )
        == 0
    )
    capsys.readouterr()
    # Existing certificate does not cover the new bind: setup
    # fails and stored settings stay coherent with the cert.
    assert (
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "setup",
                "--bind",
                "192.168.1.99",
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert ServerSettings.load(data_dir).bind_host == "192.168.1.10"
    assert cli.main(["--data-dir", str(data_dir), "pair"]) == 0
    capsys.readouterr()


def test_cli_approval_request_warns_about_secrets(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli = _load_cli()
    data_dir = tmp_path / "server-data"
    assert (
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "setup",
                "--bind",
                "192.168.1.10",
                "--provider",
                "none",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "approval-request",
                "--reason",
                "Uji peringatan",
                "--description",
                "Tanpa rahasia",
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    assert "do not put secrets" in captured.err


def _counting_transactions(runtime: ApkServerRuntime) -> list[int]:
    original = runtime.store.transaction
    calls = [0]

    def counting():  # type: ignore[no-untyped-def]
        calls[0] += 1
        return original()

    runtime.store.transaction = counting  # type: ignore[method-assign]
    return calls


def test_approval_nonce_batch_and_status_sync_writes(
    tmp_path: Path,
) -> None:
    from tests.test_apk_api import _inject_approval

    clock = ApiClock()
    runtime, _ = _runtime(tmp_path, clock)
    client = _pair_via_runtime(runtime, clock)
    try:
        for index in range(20):
            _inject_approval(
                runtime, clock, request_id=f"approval-batch-{index}"
            )
        calls = _counting_transactions(runtime)
        status, envelope = client.call("GET", "/v1/approvals")
        assert status == 200, envelope
        assert envelope["data"]["pending_count"] == 20
        # Nonce issuance for 20 approvals is one batch transaction
        # (plus at most the gateway replay/audit transactions),
        # never one write transaction per approval.
        assert calls[0] <= 6

        # Status sync expiring 20 requests is one batch write.
        clock.now += timedelta(minutes=11)
        calls[0] = 0
        assert runtime.approvals.pending_count() == 0
        assert calls[0] <= 2
    finally:
        runtime.close()


def test_approval_decision_atomic_and_recovery(
    tmp_path: Path,
) -> None:
    from tests.test_apk_api import _inject_approval

    clock = ApiClock()
    runtime, _ = _runtime(tmp_path, clock)
    client = _pair_via_runtime(runtime, clock)
    try:
        _inject_approval(runtime, clock, request_id="approval-atomic-1")
        status, envelope = client.call("GET", "/v1/approvals")
        pending = envelope["data"]["pending"][0]

        original_upsert = runtime.store.upsert_approval_binding

        def failing_upsert(**kwargs: object) -> None:
            raise RuntimeError("simulated binding write failure")

        runtime.store.upsert_approval_binding = (  # type: ignore[method-assign]
            failing_upsert
        )
        try:
            status, _ = client.call(
                "POST",
                "/v1/approvals/approval-atomic-1/decision",
                {
                    "idempotency_key": "idem-atomic-0001",
                    "fingerprint": pending["fingerprint"],
                    "decision": "allow_once",
                    "nonce": pending["nonce"],
                    "fresh_presence": {
                        "method": "pin",
                        "authenticated_at": clock.now.isoformat(),
                    },
                },
            )
        finally:
            runtime.store.upsert_approval_binding = (  # type: ignore[method-assign]
                original_upsert
            )
        assert status == 409
        # Rolled back as one unit: still pending, no binding, no
        # decision row.
        record = runtime.store.get_approval_request(
            "approval-atomic-1"
        )
        assert record is not None and record.status == "pending"
        assert runtime.store.list_approval_bindings() == ()
        assert (
            runtime.store.get_approval_decision("approval-atomic-1")
            is None
        )

        # Retry with a fresh nonce succeeds completely.
        status, envelope = client.call("GET", "/v1/approvals")
        pending = envelope["data"]["pending"][0]
        status, envelope = client.call(
            "POST",
            "/v1/approvals/approval-atomic-1/decision",
            {
                "idempotency_key": "idem-atomic-0002",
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
        assert len(runtime.store.list_approval_bindings()) == 1
        assert (
            runtime.store.get_approval_decision("approval-atomic-1")
            is not None
        )

        # Legacy divergence (approved without binding) is revoked
        # fail-closed on sync instead of being listed as approved.
        with runtime.store.transaction() as conn:
            conn.execute(
                "DELETE FROM approval_bindings WHERE request_id = ?",
                ("approval-atomic-1",),
            )
        status, envelope = client.call("GET", "/v1/approvals")
        assert status == 200
        assert envelope["data"]["pending_count"] == 0
        record = runtime.store.get_approval_request(
            "approval-atomic-1"
        )
        assert record is not None and record.status == "revoked"
        events = [
            event.event_type
            for event in runtime.store.audit_events(limit=100)
        ]
        assert "approval_state_recovered" in events
    finally:
        runtime.close()
