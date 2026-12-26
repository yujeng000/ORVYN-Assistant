"""Subfase 2A persistent APK store tests."""

import shutil
import sqlite3
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from home_server.apk_auth import ApkAuthService
from home_server.apk_contracts import ApkApiError
from home_server.apk_store import (
    ApkStore,
    ApkStoreError,
    check_database_file,
    hash_secret,
    sanitize_audit_details,
)

NOW = datetime(2026, 12, 26, 2, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


def _store(tmp_path: Path, clock: Clock | None = None) -> ApkStore:
    store = ApkStore(tmp_path / "data" / "server.db", clock=clock or Clock())
    store.initialize()
    return store


def test_store_migration_permissions_and_identity(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    try:
        server_id = store.server_id()
        assert server_id.startswith("alcyone-")
        assert stat.S_IMODE(store.path.stat().st_mode) & 0o077 == 0
        assert stat.S_IMODE(store.path.parent.stat().st_mode) & 0o077 == 0
        with store.read() as conn:
            assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
            assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        check = store.backup_check()
        assert check["ok"] is True
        assert check["audit_chain_valid"] is True
    finally:
        store.close()

    reopened = _store(tmp_path, clock)
    try:
        assert reopened.server_id() == server_id
    finally:
        reopened.close()


def test_store_rejects_symlink_database(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    target = tmp_path / "elsewhere.db"
    target.touch()
    (data / "server.db").symlink_to(target)
    store = ApkStore(data / "server.db", clock=Clock())
    with pytest.raises(ApkStoreError):
        store.initialize()


def test_audit_hash_chain_append_only_and_tamper_evident(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    try:
        store.append_audit(
            event_type="device_paired",
            actor_id="apk-device:device-1",
            device_id="device-1",
            details={"device_name": "HP"},
        )
        store.append_audit(event_type="device_logout", device_id="device-1")
        valid, count = store.verify_audit_chain()
        assert valid is True
        assert count >= 3

        with store.transaction() as conn, pytest.raises(sqlite3.Error):
            conn.execute(
                "UPDATE audit_events SET event_type = 'x' WHERE seq = 1"
            )
    finally:
        store.close()

    # Tamper outside the append-only triggers: chain must detect it.
    raw = sqlite3.connect(tmp_path / "data" / "server.db")
    raw.execute("DROP TRIGGER audit_events_no_update")
    raw.execute(
        "UPDATE audit_events SET details_json = '{}' WHERE seq = 2"
    )
    raw.commit()
    raw.close()

    # Startup fails closed on a broken audit chain.
    with pytest.raises(ApkStoreError):
        _store(tmp_path)
    # Read-only backup check still reports the damage.
    result = check_database_file(tmp_path / "data" / "server.db")
    assert result["ok"] is False
    assert result["audit_chain_valid"] is False


def test_audit_details_reject_secrets() -> None:
    with pytest.raises(ApkStoreError):
        sanitize_audit_details({"access_token": "nope"})
    with pytest.raises(ApkStoreError):
        sanitize_audit_details({"pairing_code": "nope"})
    assert sanitize_audit_details({"count": 2}) == {"count": 2}


def test_secrets_are_stored_only_as_hashes(tmp_path: Path) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    auth = ApkAuthService(store, clock=clock)
    try:
        code, _ = auth.create_pairing_code()
        pair = auth.redeem_pairing(
            pairing_code=code,
            device_name="HP Akbar",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip="192.168.1.50",
        )
        raw_bytes = store.path.read_bytes()
        wal = Path(f"{store.path}-wal")
        if wal.exists():
            raw_bytes += wal.read_bytes()
        assert code.replace("-", "").encode() not in raw_bytes
        assert pair.access_token.encode() not in raw_bytes
        assert pair.refresh_token.encode() not in raw_bytes
        with store.read() as conn:
            stored = conn.execute(
                "SELECT token_hash FROM access_tokens"
            ).fetchone()[0]
        assert stored == hash_secret("access-token", pair.access_token)
    finally:
        store.close()


def test_replay_idempotency_and_rate_limit_persistence(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    try:
        assert store.claim_request_replay(
            device_id="device-1",
            request_id="req-00000001",
            action="api.apk.chat",
            now=clock.now,
        )
        assert not store.claim_request_replay(
            device_id="device-1",
            request_id="req-00000001",
            action="api.apk.chat",
            now=clock.now,
        )
        assert store.claim_idempotency(
            device_id="device-1",
            idempotency_key="idem-00000001",
            request_id="req-00000001",
            request_hash="abc",
            now=clock.now,
        )
        assert not store.claim_idempotency(
            device_id="device-1",
            idempotency_key="idem-00000001",
            request_id="req-00000002",
            request_hash="abc",
            now=clock.now,
        )
        store.complete_idempotency(
            device_id="device-1",
            idempotency_key="idem-00000001",
            status_code=200,
            response_json='{"ok":true}',
        )
        record = store.get_idempotency(
            device_id="device-1",
            idempotency_key="idem-00000001",
            now=clock.now,
        )
        assert record is not None
        assert record.state == "completed"
        assert record.status_code == 200

        for _ in range(3):
            assert store.consume_rate_limit(
                bucket="pairing:ip:192.168.1.50",
                limit=3,
                window=timedelta(minutes=5),
                now=clock.now,
            )
        assert not store.consume_rate_limit(
            bucket="pairing:ip:192.168.1.50",
            limit=3,
            window=timedelta(minutes=5),
            now=clock.now,
        )
        clock.now += timedelta(minutes=6)
        assert store.consume_rate_limit(
            bucket="pairing:ip:192.168.1.50",
            limit=3,
            window=timedelta(minutes=5),
            now=clock.now,
        )
    finally:
        store.close()

    reopened = _store(tmp_path, clock)
    try:
        assert not reopened.claim_request_replay(
            device_id="device-1",
            request_id="req-00000001",
            action="api.apk.chat",
            now=clock.now,
        )
    finally:
        reopened.close()


def test_backup_file_check_read_only(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.append_audit(event_type="device_paired", device_id="device-1")
    store.close()
    backup = tmp_path / "backup.db"
    shutil.copyfile(tmp_path / "data" / "server.db", backup)
    backup.chmod(0o600)
    result = check_database_file(backup)
    assert result["ok"] is True
    assert result["audit_chain_valid"] is True

    broken = tmp_path / "broken.db"
    broken.write_bytes(b"not a database")
    assert check_database_file(broken)["ok"] is False


# -- Security-review regressions --


def test_m8_backup_check_permissions_and_uri_path(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store = ApkStore(tmp_path / "data" / "server.db", clock=clock)
    store.initialize()
    store.append_audit(event_type="device_paired", device_id="d1")
    assert store.backup_check()["ok"] is True
    store.close()

    # Path with '?' and spaces must still open read-only.
    odd_dir = tmp_path / "back?up dir"
    odd_dir.mkdir(mode=0o700)
    odd_dir.chmod(0o700)
    backup = odd_dir / "copy?.db"
    shutil.copyfile(tmp_path / "data" / "server.db", backup)
    backup.chmod(0o600)
    result = check_database_file(backup)
    assert result["ok"] is True, result
    assert result["backup_scope"] == "database_file_only"

    backup.chmod(0o644)
    result = check_database_file(backup)
    assert result["ok"] is False
    assert result["owner_only"] is False

    backup.chmod(0o600)
    odd_dir.chmod(0o755)
    result = check_database_file(backup)
    assert result["ok"] is False
    assert result["directory_owner_only"] is False


def test_m10_permissive_db_and_shared_dir_refused(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store = ApkStore(tmp_path / "data" / "server.db", clock=clock)
    store.initialize()
    store.close()
    (tmp_path / "data" / "server.db").chmod(0o644)
    with pytest.raises(ApkStoreError):
        ApkStore(
            tmp_path / "data" / "server.db", clock=clock
        ).initialize()

    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    shared.chmod(0o755)
    (shared / "unrelated.txt").write_text("keep")
    with pytest.raises(ApkStoreError):
        ApkStore(shared / "server.db", clock=clock).initialize()
    # The shared directory was not chmodded silently.
    assert shared.stat().st_mode & 0o077 != 0
    assert (shared / "unrelated.txt").exists()


def test_m10_migration_v1_to_v3_with_backup_and_legacy_chain(
    tmp_path: Path,
) -> None:
    import hashlib

    from home_server.apk_store import _MIGRATION_V1

    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    data.chmod(0o700)
    db_path = data / "server.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(_MIGRATION_V1)
    conn.execute("PRAGMA user_version=1")
    conn.execute(
        "INSERT INTO server_identity (id, server_id, created_at) "
        "VALUES (1, 'alcyone-legacy', '2026-12-26T00:00:00+00:00')"
    )
    conn.execute(
        "INSERT INTO devices (device_id, name, scopes_json, status, "
        "app_version, protocol_version, created_at) VALUES "
        "('device-legacy', 'HP', '[\"chat\"]', 'authorized', "
        "'1.0.0', '1.0', '2026-12-26T00:00:00+00:00')"
    )
    # Legacy "|"-joined audit hash must stay verifiable.
    material = "|".join(
        [
            "0" * 64,
            "eventlegacy1",
            "2026-12-26T00:00:00+00:00",
            "server_initialized",
            "local-admin",
            "",
            "",
            "{}",
        ]
    )
    conn.execute(
        "INSERT INTO audit_events (event_id, timestamp, event_type, "
        "actor_id, device_id, request_id, details_json, prev_hash, "
        "event_hash) VALUES (?, ?, ?, ?, NULL, NULL, '{}', ?, ?)",
        (
            "eventlegacy1",
            "2026-12-26T00:00:00+00:00",
            "server_initialized",
            "local-admin",
            "0" * 64,
            hashlib.sha256(material.encode()).hexdigest(),
        ),
    )
    conn.execute(
        "INSERT INTO idempotency (device_id, idempotency_key, "
        "request_id, request_hash, state, status_code, "
        "response_json, created_at, expires_at) VALUES "
        "('device-legacy', 'idem-legacy-chat', 'req-legacy-1', "
        "'hash', 'completed', 200, ?, "
        "'2026-12-26T00:00:00+00:00', "
        "'2026-12-27T00:00:00+00:00')",
        (
            '{"data":{"text":"legacy-chat-secret-text",'
            '"master_status":"completed"}}',
        ),
    )
    conn.execute(
        "INSERT INTO idempotency (device_id, idempotency_key, "
        "request_id, request_hash, state, status_code, "
        "response_json, created_at, expires_at) VALUES "
        "('device-legacy', 'idem-legacy-decision', 'req-legacy-2', "
        "'hash', 'completed', 200, ?, "
        "'2026-12-26T00:00:00+00:00', "
        "'2026-12-27T00:00:00+00:00')",
        ('{"data":{"decision":"deny","status":"denied"}}',),
    )
    conn.commit()
    conn.close()
    db_path.chmod(0o600)
    # Five stale pre-migration backups: migration keeps at most 3.
    import os

    for index in range(5):
        stale = data / f"server.db.pre-v2-2020010{index}T000000.bak"
        stale.write_bytes(b"stale-backup")
        stale.chmod(0o600)
        os.utime(stale, (1_600_000_000 + index, 1_600_000_000 + index))

    clock = Clock()
    store = ApkStore(db_path, clock=clock)
    try:
        assert store.initialize() == "alcyone-legacy"
        with store.read() as read_conn:
            version = read_conn.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
        assert version == 3
        assert store.get_device("device-legacy") is not None
        valid, _ = store.verify_audit_chain()
        assert valid is True
        backups = list(data.glob("*.pre-v*.bak"))
        # Pre-migration backups are bounded (newest 3 kept).
        assert 1 <= len(backups) <= 3
        assert all(
            backup.stat().st_mode & 0o077 == 0 for backup in backups
        )
        # Legacy chat plaintext is scrubbed from the migrated
        # database and from its pre-migration backup; approval
        # decision responses remain replayable.
        raw = db_path.read_bytes()
        wal = Path(f"{db_path}-wal")
        if wal.exists():
            raw += wal.read_bytes()
        assert b"legacy-chat-secret-text" not in raw
        for backup in backups:
            assert b"legacy-chat-secret-text" not in (
                backup.read_bytes()
            )
        with store.read() as read_conn:
            rows = {
                row[0]: row[1]
                for row in read_conn.execute(
                    "SELECT idempotency_key, response_json "
                    "FROM idempotency"
                )
            }
        assert rows["idem-legacy-chat"] is None
        assert rows["idem-legacy-decision"] is not None
    finally:
        store.close()


def test_audit_sampling_dict_bounded_many_keys(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    try:
        store._audit_sample_max_entries = 8
        emitted = 0
        for index in range(100):
            emitted += store.append_audit_sampled(
                event_type="auth_failed",
                sample_key=f"auth_failed:10.0.0.{index}",
                details={"client_ip": f"10.0.0.{index}"},
                limit=1,
                global_limit=3,
            )
        # Global bucket first: only 3 emitted, and per-key entries
        # were created only for those (plus the global entry).
        assert emitted == 3
        assert len(store._audit_sample) <= 4

        clock.now += timedelta(minutes=2)
        emitted = 0
        for index in range(20):
            emitted += store.append_audit_sampled(
                event_type="auth_failed",
                sample_key=f"auth_failed:10.0.1.{index}",
                details={"client_ip": f"10.0.1.{index}"},
                limit=1,
                global_limit=100,
            )
        assert emitted == 20
        # Hard cap with oldest eviction.
        assert len(store._audit_sample) <= 8
    finally:
        store.close()


def test_rate_limit_exhausted_peek_avoids_write(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    try:
        assert store.consume_rate_limit(
            bucket="pairing:ip:192.168.1.50",
            limit=1,
            window=timedelta(minutes=5),
            now=clock.now,
        )
        assert store.rate_limit_exhausted(
            bucket="pairing:ip:192.168.1.50",
            limit=1,
            window=timedelta(minutes=5),
            now=clock.now,
        )
        original = store.transaction
        calls = [0]

        def counting_transaction():  # type: ignore[no-untyped-def]
            calls[0] += 1
            return original()

        store.transaction = counting_transaction  # type: ignore[method-assign]
        try:
            for _ in range(50):
                assert not store.consume_rate_limit(
                    bucket="pairing:ip:192.168.1.50",
                    limit=1,
                    window=timedelta(minutes=5),
                    now=clock.now,
                )
        finally:
            store.transaction = original  # type: ignore[method-assign]
        assert calls[0] == 0
    finally:
        store.close()


def test_prune_refresh_tokens_keeps_reuse_evidence(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store = _store(tmp_path, clock)
    auth = ApkAuthService(store, clock=clock)
    try:
        code, _ = auth.create_pairing_code()
        pair = auth.redeem_pairing(
            pairing_code=code,
            device_name="HP",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip="192.168.1.50",
        )
        clock.now += timedelta(days=6)
        rotated = auth.refresh(
            refresh_token=pair.refresh_token,
            client_ip="192.168.1.50",
        )
        # Past the old token's idle expiry but well before family
        # absolute expiry: the used token must be retained so
        # reuse still revokes the family.
        counts = store.prune_expired(clock.now + timedelta(days=2))
        assert counts["refresh_tokens"] == 0
        with store.read() as conn:
            remaining = conn.execute(
                "SELECT COUNT(*) FROM refresh_tokens"
            ).fetchone()[0]
        assert remaining == 2
        clock.now += timedelta(days=2)
        with pytest.raises(ApkApiError):
            auth.refresh(
                refresh_token=pair.refresh_token,
                client_ip="192.168.1.50",
            )
        # Reuse revoked the family: the successor is dead too.
        with pytest.raises(ApkApiError):
            auth.refresh(
                refresh_token=rotated.refresh_token,
                client_ip="192.168.1.50",
            )

        # After absolute expiry everything is pruned.
        counts = store.prune_expired(clock.now + timedelta(days=31))
        assert counts["refresh_tokens"] >= 1
        assert counts["session_families"] >= 1
        with store.read() as conn:
            assert conn.execute(
                "SELECT COUNT(*) FROM refresh_tokens"
            ).fetchone()[0] == 0
            assert conn.execute(
                "SELECT COUNT(*) FROM session_families"
            ).fetchone()[0] == 0
    finally:
        store.close()
