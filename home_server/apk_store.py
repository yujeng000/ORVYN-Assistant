"""Persistent SQLite state for the ALCYONE APK backend.

One owner-only SQLite database holds the server identity, paired
devices, pairing-code hashes, session families, access/refresh token
hashes, request replay claims, idempotency records, approval nonces
and decisions, rate-limit buckets, and an append-only hash-chained
audit log.  Plaintext pairing codes and tokens are never stored.

The store is the single source of truth for device/session state;
in-memory registries elsewhere are synchronized views only.
"""

import hashlib
import json
import os
import re
import sqlite3
import stat
import threading
import unicodedata
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import TracebackType
from urllib.parse import quote
from uuid import uuid4

from home_server.apk_contracts import (
    ApkScope,
    DeviceRecord,
    DeviceStatus,
)

SCHEMA_VERSION = 3
_AUDIT_GENESIS = "0" * 64
_AUDIT_SAMPLE_MAX_ENTRIES = 1024
_PRE_MIGRATION_BACKUP_KEEP = 3
_SAFE_DETAIL_KEY = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SECRET_VALUE_PATTERNS = (
    re.compile(r"alcyone_(?:at|rt)_[A-Za-z0-9_-]+"),
    re.compile(r"(?i)bearer\s+\S+"),
    re.compile(r"(?i)(?:api[_-]?key|password|secret|token)\s*[:=]\s*\S+"),
    re.compile(r"(?i)\b[0-9a-f]{4}(?:-[0-9a-f]{4}){7}\b"),
    re.compile(r"\b[A-Za-z0-9_-]{40,}\b"),
)
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_FORBIDDEN_DETAIL_FRAGMENTS = (
    "password",
    "secret",
    "api_key",
    "apikey",
    "token",
    "pairing_code",
    "private_key",
    "credential",
    "authorization",
)

type AuditScalar = str | int | float | bool | None


@dataclass(slots=True)
class _AuditSampleState:
    window_start: datetime
    emitted: int = 0
    suppressed: int = 0


class ApkStoreError(RuntimeError):
    """Raised when persistent APK state cannot be trusted or written."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def hash_secret(domain: str, value: str) -> str:
    """Domain-separated SHA-256 hash for stored bearer secrets."""

    return hashlib.sha256(
        f"alcyone-apk:{domain}:{value}".encode()
    ).hexdigest()


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ApkStoreError("stored timestamp is not timezone-aware.")
    return parsed


def sanitize_audit_details(
    details: Mapping[str, AuditScalar] | None,
) -> dict[str, AuditScalar]:
    """Keep audit metadata scalar, bounded, and secret-free."""

    if not details:
        return {}
    clean: dict[str, AuditScalar] = {}
    for key, value in details.items():
        if _SAFE_DETAIL_KEY.fullmatch(key) is None:
            raise ApkStoreError(f"unsafe audit detail key: {key!r}")
        if any(fragment in key for fragment in _FORBIDDEN_DETAIL_FRAGMENTS):
            raise ApkStoreError(f"secret-bearing audit detail key: {key!r}")
        if isinstance(value, str):
            text = "".join(
                " "
                if unicodedata.category(char) in {"Cc", "Cf", "Cs"}
                else char
                for char in value
            )
            text = re.sub(r"\s+", " ", text).strip()[:200]
            for pattern in _SECRET_VALUE_PATTERNS:
                text = pattern.sub("[redacted]", text)
            clean[key] = text
        elif value is None or isinstance(value, (bool, int, float)):
            clean[key] = value
        else:
            raise ApkStoreError("audit details must be scalar.")
    return clean


@dataclass(frozen=True, slots=True)
class AuditRecord:
    seq: int
    event_id: str
    timestamp: datetime
    event_type: str
    actor_id: str | None
    device_id: str | None
    request_id: str | None
    details: dict[str, AuditScalar]
    prev_hash: str
    event_hash: str


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    device_id: str
    idempotency_key: str
    request_id: str
    request_hash: str
    state: str
    status_code: int | None
    response_json: str | None
    created_at: datetime
    expires_at: datetime
    response_hash: str | None = None
    response_meta: dict[str, object] | None = None


@dataclass(frozen=True, slots=True)
class ApprovalRequestRecord:
    """Persisted approval request (binding + state + inbox row)."""

    request_id: str
    fingerprint: str
    request_json: str
    status: str
    origin: str
    created_at: datetime
    expires_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class ApprovalBindingRecord:
    """Persisted approval binding created by a processed decision."""

    approval_id: str
    request_id: str
    fingerprint: str
    approver_id: str
    capability: str
    target: str
    decision: str
    status: str
    created_at: datetime
    expires_at: datetime | None
    consumed_at: datetime | None


@dataclass(frozen=True, slots=True)
class ApprovalDecisionRecord:
    approval_request_id: str
    fingerprint: str
    device_id: str
    decision: str
    resulting_status: str
    decided_at: datetime


_MIGRATION_V1 = """
CREATE TABLE IF NOT EXISTS server_identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    server_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('authorized', 'revoked')),
    app_version TEXT NOT NULL,
    protocol_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT,
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS pairing_codes (
    code_hash TEXT PRIMARY KEY,
    scopes_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS session_families (
    family_id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    created_at TEXT NOT NULL,
    absolute_expires_at TEXT NOT NULL,
    idle_expires_at TEXT NOT NULL,
    last_refresh_at TEXT,
    generation INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    revoke_reason TEXT
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    family_id TEXT NOT NULL REFERENCES session_families(family_id),
    generation INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS access_tokens (
    token_hash TEXT PRIMARY KEY,
    family_id TEXT NOT NULL REFERENCES session_families(family_id),
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS rate_limits (
    bucket_hash TEXT PRIMARY KEY,
    window_start TEXT NOT NULL,
    count INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS request_replay (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    action TEXT NOT NULL,
    seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (device_id, request_id)
);
CREATE TABLE IF NOT EXISTS idempotency (
    device_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_id TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('in_progress', 'completed')),
    status_code INTEGER,
    response_json TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (device_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS approval_nonces (
    nonce_hash TEXT PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    approval_request_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);
CREATE TABLE IF NOT EXISTS approval_decisions (
    approval_request_id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    device_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    resulting_status TEXT NOT NULL,
    decided_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_id TEXT,
    device_id TEXT,
    request_id TEXT,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_access_tokens_device
    ON access_tokens(device_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family
    ON refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_session_families_device
    ON session_families(device_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_device
    ON audit_events(device_id, seq);
CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
"""


_MIGRATION_V2 = """
ALTER TABLE refresh_tokens ADD COLUMN grace_ciphertext TEXT;
ALTER TABLE refresh_tokens ADD COLUMN grace_expires_at TEXT;
ALTER TABLE idempotency ADD COLUMN response_hash TEXT;
ALTER TABLE idempotency ADD COLUMN response_meta_json TEXT;
CREATE TABLE IF NOT EXISTS approval_requests (
    request_id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    request_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN (
        'pending', 'approved', 'denied', 'expired', 'executing',
        'completed', 'failed', 'revoked')),
    origin TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approval_bindings (
    approval_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE
        REFERENCES approval_requests(request_id),
    fingerprint TEXT NOT NULL,
    approver_id TEXT NOT NULL,
    capability TEXT NOT NULL,
    target TEXT NOT NULL,
    decision TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    consumed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_approval_requests_status
    ON approval_requests(status, expires_at);
"""

_MIGRATION_V3 = """
ALTER TABLE server_identity
    ADD COLUMN certificate_fingerprint_sha256 TEXT;
ALTER TABLE pairing_codes
    ADD COLUMN certificate_fingerprint_sha256 TEXT;
-- Legacy builds could persist a completed chat answer in
-- idempotency.response_json.  Scrub chat-shaped (and malformed)
-- plaintext; approval-decision responses contain no chat text and
-- remain replayable.  secure_delete + VACUUM after migration and
-- scrubbing of the pre-migration backup remove freelist copies.
UPDATE idempotency
SET response_json = NULL,
    response_meta_json = '{"legacy_scrubbed":true}'
WHERE response_json IS NOT NULL
  AND (
      json_valid(response_json) = 0
      OR json_extract(response_json, '$.data.text') IS NOT NULL
      OR json_extract(response_json, '$.text') IS NOT NULL
  );
"""

# Files that mark a directory as a dedicated ALCYONE data directory.
_KNOWN_DATA_FILES = frozenset(
    {
        "alcyone-server.db",
        "alcyone-server.db-wal",
        "alcyone-server.db-shm",
        "server.db",
        "server.db-wal",
        "server.db-shm",
        "server.json",
        ".server.json.tmp",
        "server-cert.pem",
        "server-key.pem",
        ".server-cert.pem.tmp",
        ".server-key.pem.tmp",
        "server.lock",
    }
)


def prepare_data_directory(path: Path) -> None:
    """Create/restrict a dedicated data directory, fail closed.

    A pre-existing directory is only chmodded to owner-only when it
    is empty or contains exclusively known ALCYONE data files; a
    shared directory with unrelated content is never chmodded
    silently and is refused instead.
    """

    if path.is_symlink():
        raise ApkStoreError("data directory must not be a symlink.")
    if not path.exists():
        path.mkdir(parents=True, mode=0o700)
        os.chmod(path, 0o700)
        return
    if not path.is_dir():
        raise ApkStoreError("data directory is not a directory.")
    if stat.S_IMODE(path.stat().st_mode) & 0o077 == 0:
        return
    names = {entry.name for entry in path.iterdir()}
    known = names <= _KNOWN_DATA_FILES or all(
        name in _KNOWN_DATA_FILES
        or ".pre-v" in name
        and name.endswith(".bak")
        for name in names
    )
    if not known:
        raise ApkStoreError(
            "data directory has group/other permissions and "
            "contains unrelated files; refusing to chmod a shared "
            "directory. Use a dedicated directory or restrict it "
            "to owner-only (chmod 700) yourself."
        )
    os.chmod(path, 0o700)


class ApkStore:
    """Thread-safe transactional store backed by one SQLite file."""

    def __init__(
        self,
        path: Path,
        *,
        clock: Callable[[], datetime] = _utc_now,
        create: bool = True,
    ) -> None:
        self._path = path
        self._clock = clock
        self._create = create
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._tx_depth = 0
        self._tx_counter = 0
        self._audit_sample: OrderedDict[str, _AuditSampleState] = (
            OrderedDict()
        )
        self._audit_sample_max_entries = _AUDIT_SAMPLE_MAX_ENTRIES
        self._audit_sample_lock = threading.Lock()

    # -- lifecycle -----------------------------------------------------

    @property
    def path(self) -> Path:
        return self._path

    def initialize(self) -> str:
        """Create/migrate the database and return the server ID.

        Startup fails closed: a permissive or symlinked database,
        a failed integrity/foreign-key check, or a broken audit
        hash chain all refuse to start.  Migrations run in one
        transaction after a pre-migration backup copy.
        """

        with self._lock:
            if self._conn is not None:
                return self.server_id()
            existed = self._prepare_filesystem()
            old_umask = os.umask(0o077)
            try:
                conn = sqlite3.connect(
                    self._path,
                    timeout=5.0,
                    isolation_level=None,
                    check_same_thread=False,
                )
            finally:
                os.umask(old_umask)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=FULL")
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("PRAGMA busy_timeout=5000")
                conn.execute("PRAGMA secure_delete=ON")
                self._harden_file_permissions()
                version = int(
                    conn.execute("PRAGMA user_version").fetchone()[0]
                )
                if version > SCHEMA_VERSION:
                    raise ApkStoreError(
                        "database schema is newer than this server "
                        f"supports ({version} > {SCHEMA_VERSION})."
                    )
                if version < SCHEMA_VERSION:
                    self._migrate(conn, from_version=version,
                                  existed=existed)
                check = _check_connection(conn)
                if not check["ok"]:
                    raise ApkStoreError(
                        "database failed startup verification "
                        "(integrity, foreign keys, schema, or audit "
                        "chain); refusing to start. Run backup-check "
                        "for details and restore a known-good backup."
                    )
                self._conn = conn
                server_id = self._ensure_server_identity(conn)
            except BaseException:
                conn.close()
                self._conn = None
                raise
            self._harden_file_permissions()
            return server_id

    def _migrate(
        self,
        conn: sqlite3.Connection,
        *,
        from_version: int,
        existed: bool,
    ) -> None:
        has_tables = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
        ).fetchone()[0] > 0
        if existed and has_tables:
            backup = self._pre_migration_backup(conn, from_version)
            # The backup must not become a permanent plaintext
            # copy of legacy chat idempotency responses.
            self._scrub_backup_file(backup)
            self._prune_pre_migration_backups()
            # Older kept backups must not retain legacy plaintext
            # either; a backup that cannot be scrubbed is deleted
            # by _scrub_backup_file and migration continues with
            # the remaining bounded set.
            for kept in self._path.parent.glob(
                f"{self._path.name}.pre-v*.bak"
            ):
                if kept == backup or kept.is_symlink():
                    continue
                with suppress(ApkStoreError):
                    self._scrub_backup_file(kept)
        scripts: list[str] = []
        if from_version < 1:
            scripts.append(_MIGRATION_V1)
        if from_version < 2:
            scripts.append(_MIGRATION_V2)
        if from_version < 3:
            scripts.append(_MIGRATION_V3)
        body = "\n".join(scripts)
        try:
            conn.executescript(
                "BEGIN IMMEDIATE;\n"
                + body
                + f"\nPRAGMA user_version={SCHEMA_VERSION};\nCOMMIT;"
            )
        except BaseException:
            with suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
            raise ApkStoreError(
                "database migration failed and was rolled back; "
                "the pre-migration backup was kept."
            ) from None
        if existed and has_tables:
            # Remove scrubbed plaintext from freelist/WAL pages.
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                conn.execute("VACUUM")
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error as exc:
                raise ApkStoreError(
                    "database migration scrub could not be "
                    "compacted; refusing to start."
                ) from exc
            self._harden_file_permissions()

    def _pre_migration_backup(
        self,
        conn: sqlite3.Connection,
        from_version: int,
    ) -> Path:
        stamp = self._clock().strftime("%Y%m%dT%H%M%S")
        backup = Path(
            f"{self._path}.pre-v{SCHEMA_VERSION}-{stamp}.bak"
        )
        counter = 0
        while backup.exists() or backup.is_symlink():
            counter += 1
            backup = Path(
                f"{self._path}.pre-v{SCHEMA_VERSION}-{stamp}"
                f"-{counter}.bak"
            )
        fd = os.open(
            backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        os.close(fd)
        try:
            dest = sqlite3.connect(backup, timeout=5.0)
            try:
                conn.backup(dest)
            finally:
                dest.close()
            os.chmod(backup, 0o600)
            dir_fd = os.open(self._path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except BaseException:
            with suppress(OSError):
                backup.unlink()
            raise ApkStoreError(
                "could not create the pre-migration backup; "
                "migration was not attempted."
            ) from None
        _ = from_version
        return backup

    @staticmethod
    def _scrub_backup_file(backup: Path) -> None:
        """Scrub legacy chat plaintext from a pre-migration backup."""

        try:
            conn = sqlite3.connect(backup, timeout=5.0)
            try:
                conn.execute("PRAGMA secure_delete=ON")
                tables = {
                    str(row[0])
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master "
                        "WHERE type='table'"
                    )
                }
                if "idempotency" in tables:
                    columns = {
                        str(row[1])
                        for row in conn.execute(
                            "PRAGMA table_info(idempotency)"
                        )
                    }
                    meta = (
                        ", response_meta_json = "
                        "'{\"legacy_scrubbed\":true}'"
                        if "response_meta_json" in columns
                        else ""
                    )
                    conn.execute(
                        "UPDATE idempotency "
                        f"SET response_json = NULL{meta} "
                        "WHERE response_json IS NOT NULL AND ("
                        "json_valid(response_json) = 0 OR "
                        "json_extract(response_json, "
                        "'$.data.text') IS NOT NULL OR "
                        "json_extract(response_json, "
                        "'$.text') IS NOT NULL)"
                    )
                    conn.commit()
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                conn.execute("VACUUM")
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                conn.close()
            os.chmod(backup, 0o600)
        except (OSError, sqlite3.Error) as exc:
            with suppress(OSError):
                backup.unlink()
            raise ApkStoreError(
                "could not scrub the pre-migration backup; "
                "migration was not attempted."
            ) from exc

    def _prune_pre_migration_backups(self) -> None:
        """Keep only the newest few pre-migration backups."""

        pattern = f"{self._path.name}.pre-v*.bak"
        candidates = [
            entry
            for entry in self._path.parent.glob(pattern)
            if entry.is_file() and not entry.is_symlink()
        ]
        candidates.sort(
            key=lambda entry: (entry.stat().st_mtime, entry.name)
        )
        excess = candidates[:-_PRE_MIGRATION_BACKUP_KEEP]
        for entry in excess:
            with suppress(OSError):
                entry.unlink()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> "ApkStore":
        self.initialize()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def _prepare_filesystem(self) -> bool:
        """Validate/create files; return True if the DB existed."""

        parent = self._path.parent
        if not self._create:
            if parent.is_symlink() or not parent.is_dir():
                raise ApkStoreError(
                    "server data directory does not exist; "
                    "run setup first."
                )
            if not self._path.exists():
                raise ApkStoreError(
                    "server database does not exist; "
                    "run setup first."
                )
        else:
            prepare_data_directory(parent)
        if self._path.is_symlink():
            raise ApkStoreError("database file must not be a symlink.")
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{self._path}{suffix}")
            if sidecar.is_symlink():
                raise ApkStoreError(
                    "database WAL/SHM must not be a symlink."
                )
        if self._path.exists():
            if not self._path.is_file():
                raise ApkStoreError(
                    "database path is not a regular file."
                )
            if stat.S_IMODE(self._path.stat().st_mode) & 0o077:
                raise ApkStoreError(
                    "database file permissions are not owner-only; "
                    "refusing to start. Restrict it yourself "
                    "(chmod 600) after checking no other user "
                    "needs it."
                )
            return True
        # Create owner-only from the first byte; SQLite then opens
        # the existing empty file instead of creating a permissive
        # one under the process umask.
        fd = os.open(
            self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        os.close(fd)
        return False

    def _harden_file_permissions(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(f"{self._path}{suffix}")
            if candidate.exists() and not candidate.is_symlink():
                with suppress(OSError):
                    os.chmod(candidate, 0o600)

    def _connection(self) -> sqlite3.Connection:
        if self._conn is None:
            self.initialize()
        assert self._conn is not None
        return self._conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run statements atomically under the store lock.

        Nested transactions (same thread; the lock is re-entrant)
        join the outer transaction through a savepoint, so a
        multi-step operation such as an approval decision can make
        state + binding + decision + audit commit or roll back as
        one unit even though each helper opens its own transaction.
        """

        with self._lock:
            conn = self._connection()
            if self._tx_depth == 0:
                conn.execute("BEGIN IMMEDIATE")
                self._tx_depth = 1
                try:
                    yield conn
                except BaseException:
                    with suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    raise
                else:
                    conn.execute("COMMIT")
                finally:
                    self._tx_depth = 0
                    self._harden_file_permissions()
            else:
                self._tx_counter += 1
                savepoint = f"alcyone_sp_{self._tx_counter}"
                conn.execute(f"SAVEPOINT {savepoint}")
                self._tx_depth += 1
                try:
                    yield conn
                except BaseException:
                    with suppress(sqlite3.Error):
                        conn.execute(
                            f"ROLLBACK TO SAVEPOINT {savepoint}"
                        )
                        conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                    raise
                else:
                    conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                finally:
                    self._tx_depth -= 1

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            yield self._connection()

    # -- server identity ------------------------------------------------

    def _ensure_server_identity(self, conn: sqlite3.Connection) -> str:
        row = conn.execute(
            "SELECT server_id FROM server_identity WHERE id = 1"
        ).fetchone()
        if row is not None:
            return str(row["server_id"])
        server_id = f"alcyone-{uuid4().hex}"
        conn.execute(
            "INSERT INTO server_identity (id, server_id, created_at) "
            "VALUES (1, ?, ?)",
            (server_id, _iso(self._clock())),
        )
        self._append_audit_conn(
            conn,
            event_type="server_initialized",
            actor_id="local-admin",
            device_id=None,
            request_id=None,
            details={"schema_version": SCHEMA_VERSION},
        )
        return server_id

    def server_id(self) -> str:
        with self.read() as conn:
            row = conn.execute(
                "SELECT server_id FROM server_identity WHERE id = 1"
            ).fetchone()
        if row is None:
            raise ApkStoreError("server identity is not initialized.")
        return str(row["server_id"])

    def certificate_fingerprint(self) -> str | None:
        """Current pinned-certificate marker (None during rotation)."""

        with self.read() as conn:
            row = conn.execute(
                "SELECT certificate_fingerprint_sha256 "
                "FROM server_identity WHERE id = 1"
            ).fetchone()
        if row is None or row[0] is None:
            return None
        return str(row[0])

    def set_certificate_fingerprint(
        self,
        fingerprint: str | None,
    ) -> None:
        if fingerprint is not None and re.fullmatch(
            r"[0-9a-f]{64}", fingerprint
        ) is None:
            raise ApkStoreError(
                "certificate fingerprint marker is invalid."
            )
        with self.transaction() as conn:
            cursor = conn.execute(
                "UPDATE server_identity "
                "SET certificate_fingerprint_sha256 = ? WHERE id = 1",
                (fingerprint,),
            )
            if cursor.rowcount != 1:
                raise ApkStoreError(
                    "server identity is not initialized."
                )

    # -- audit ------------------------------------------------------------

    def append_audit(
        self,
        *,
        event_type: str,
        actor_id: str | None = None,
        device_id: str | None = None,
        request_id: str | None = None,
        details: Mapping[str, AuditScalar] | None = None,
    ) -> str:
        with self.transaction() as conn:
            return self._append_audit_conn(
                conn,
                event_type=event_type,
                actor_id=actor_id,
                device_id=device_id,
                request_id=request_id,
                details=details,
            )

    def append_audit_sampled(
        self,
        *,
        event_type: str,
        sample_key: str,
        actor_id: str | None = None,
        device_id: str | None = None,
        request_id: str | None = None,
        details: Mapping[str, AuditScalar] | None = None,
        limit: int = 3,
        global_limit: int = 60,
        window: timedelta = timedelta(minutes=1),
    ) -> bool:
        """Audit an unauthenticated failure with flood sampling.

        At most ``limit`` events per sample key and ``global_limit``
        sampled events overall are written per window, so a flood
        cannot force unbounded fsync-bound audit writes.  The next
        emitted event for a key carries the suppressed count.
        Returns True when an event was written.
        """

        if limit <= 0 or global_limit <= 0 or window <= timedelta(0):
            raise ValueError("audit sampling configuration is invalid.")
        now = self._clock()
        suppressed = 0
        with self._audit_sample_lock:
            # Global bucket first: once it is exhausted a flood from
            # many addresses creates no per-key entry at all.
            global_state = self._audit_sample.get("\x00global")
            if (
                global_state is None
                or now - global_state.window_start >= window
            ):
                global_state = _AuditSampleState(window_start=now)
                self._audit_sample["\x00global"] = global_state
            if global_state.emitted >= global_limit:
                global_state.suppressed += 1
                return False
            state = self._audit_sample.get(sample_key)
            if state is not None and now - state.window_start >= window:
                suppressed = state.suppressed
                state = _AuditSampleState(window_start=now)
                self._audit_sample[sample_key] = state
            if state is not None and state.emitted >= limit:
                state.suppressed += 1
                self._audit_sample.move_to_end(sample_key)
                return False
            if state is None:
                # Hard cap: evict expired entries first, then the
                # oldest inactive (least recently used) entries.
                # The global bucket is never evicted.
                while (
                    len(self._audit_sample)
                    >= self._audit_sample_max_entries
                ):
                    victim = next(
                        (
                            key
                            for key, value in self._audit_sample.items()
                            if key != "\x00global"
                            and now - value.window_start >= window
                        ),
                        None,
                    )
                    if victim is None:
                        victim = next(
                            (
                                key
                                for key in self._audit_sample
                                if key != "\x00global"
                            ),
                            None,
                        )
                    if victim is None:
                        return False
                    self._audit_sample.pop(victim, None)
                state = _AuditSampleState(window_start=now)
                self._audit_sample[sample_key] = state
            state.emitted += 1
            global_state.emitted += 1
            self._audit_sample.move_to_end(sample_key)
            self._audit_sample.move_to_end("\x00global")
        merged: dict[str, AuditScalar] = dict(details or {})
        if suppressed:
            merged["suppressed_count"] = suppressed
        self.append_audit(
            event_type=event_type,
            actor_id=actor_id,
            device_id=device_id,
            request_id=request_id,
            details=merged,
        )
        return True

    def append_audit_conn(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        actor_id: str | None = None,
        device_id: str | None = None,
        request_id: str | None = None,
        details: Mapping[str, AuditScalar] | None = None,
    ) -> str:
        """Append an audit event inside an existing transaction."""

        return self._append_audit_conn(
            conn,
            event_type=event_type,
            actor_id=actor_id,
            device_id=device_id,
            request_id=request_id,
            details=details,
        )

    def _append_audit_conn(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        actor_id: str | None,
        device_id: str | None,
        request_id: str | None,
        details: Mapping[str, AuditScalar] | None,
    ) -> str:
        if (
            not event_type
            or event_type != event_type.strip()
            or len(event_type) > 128
            or _CONTROL_CHARS.search(event_type)
        ):
            raise ApkStoreError("audit event_type must be normalized.")
        for identifier in (actor_id, device_id, request_id):
            if identifier is not None and (
                len(identifier) > 256
                or _CONTROL_CHARS.search(identifier)
            ):
                raise ApkStoreError("audit identifier is unsafe.")
        clean = sanitize_audit_details(details)
        timestamp = self._clock()
        if timestamp.tzinfo is None:
            raise ApkStoreError("audit clock must be timezone-aware.")
        row = conn.execute(
            "SELECT event_hash FROM audit_events "
            "ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(row["event_hash"]) if row else _AUDIT_GENESIS
        event_id = uuid4().hex
        details_json = json.dumps(
            clean, sort_keys=True, separators=(",", ":")
        )
        event_hash = _audit_event_hash(
            prev_hash=prev_hash,
            event_id=event_id,
            timestamp=_iso(timestamp),
            event_type=event_type,
            actor_id=actor_id or "",
            device_id=device_id or "",
            request_id=request_id or "",
            details_json=details_json,
        )
        conn.execute(
            "INSERT INTO audit_events (event_id, timestamp, event_type, "
            "actor_id, device_id, request_id, details_json, prev_hash, "
            "event_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event_id,
                _iso(timestamp),
                event_type,
                actor_id,
                device_id,
                request_id,
                details_json,
                prev_hash,
                event_hash,
            ),
        )
        return event_hash

    def audit_events(self, *, limit: int = 100) -> tuple[AuditRecord, ...]:
        if limit <= 0:
            raise ValueError("audit limit must be positive.")
        with self.read() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return tuple(self._audit_from_row(row) for row in reversed(rows))

    @staticmethod
    def _audit_from_row(row: sqlite3.Row) -> AuditRecord:
        return AuditRecord(
            seq=int(row["seq"]),
            event_id=str(row["event_id"]),
            timestamp=_parse_iso(str(row["timestamp"])),
            event_type=str(row["event_type"]),
            actor_id=row["actor_id"],
            device_id=row["device_id"],
            request_id=row["request_id"],
            details=json.loads(str(row["details_json"])),
            prev_hash=str(row["prev_hash"]),
            event_hash=str(row["event_hash"]),
        )

    def verify_audit_chain(self) -> tuple[bool, int]:
        with self.read() as conn:
            return _verify_chain(conn)

    # -- devices ----------------------------------------------------------

    @staticmethod
    def device_from_row(row: sqlite3.Row) -> DeviceRecord:
        scopes = tuple(
            ApkScope(value)
            for value in json.loads(str(row["scopes_json"]))
        )
        return DeviceRecord(
            device_id=str(row["device_id"]),
            name=str(row["name"]),
            scopes=scopes,
            status=DeviceStatus(str(row["status"])),
            app_version=str(row["app_version"]),
            protocol_version=str(row["protocol_version"]),
            created_at=_parse_iso(str(row["created_at"])),
            last_seen_at=(
                _parse_iso(str(row["last_seen_at"]))
                if row["last_seen_at"]
                else None
            ),
            revoked_at=(
                _parse_iso(str(row["revoked_at"]))
                if row["revoked_at"]
                else None
            ),
        )

    def list_devices(self) -> tuple[DeviceRecord, ...]:
        with self.read() as conn:
            rows = conn.execute(
                "SELECT * FROM devices ORDER BY created_at, device_id"
            ).fetchall()
        return tuple(self.device_from_row(row) for row in rows)

    def get_device(self, device_id: str) -> DeviceRecord | None:
        with self.read() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
        return self.device_from_row(row) if row else None

    # -- rate limits --------------------------------------------------------

    def rate_limit_exhausted(
        self,
        *,
        bucket: str,
        limit: int,
        window: timedelta,
        now: datetime,
    ) -> bool:
        """Read-only peek: True when the bucket is already full.

        Lets callers reject a flood (or bypass a failure bucket for
        a demonstrably valid credential) without a database write.
        """

        if limit <= 0 or window <= timedelta(0):
            raise ValueError("rate limit configuration is invalid.")
        bucket_hash = hash_secret("rate-limit", bucket)
        with self.read() as conn:
            row = conn.execute(
                "SELECT window_start, count FROM rate_limits "
                "WHERE bucket_hash = ?",
                (bucket_hash,),
            ).fetchone()
        return bool(
            row is not None
            and _parse_iso(str(row["window_start"])) + window > now
            and int(row["count"]) >= limit
        )

    def consume_rate_limit(
        self,
        *,
        bucket: str,
        limit: int,
        window: timedelta,
        now: datetime,
    ) -> bool:
        """Atomically consume one fixed-window rate-limit slot."""

        if limit <= 0 or window <= timedelta(0):
            raise ValueError("rate limit configuration is invalid.")
        if self.rate_limit_exhausted(
            bucket=bucket, limit=limit, window=window, now=now
        ):
            return False
        bucket_hash = hash_secret("rate-limit", bucket)
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT window_start, count FROM rate_limits "
                "WHERE bucket_hash = ?",
                (bucket_hash,),
            ).fetchone()
            if row is None or _parse_iso(str(row["window_start"])) + window <= now:
                conn.execute(
                    "INSERT INTO rate_limits "
                    "(bucket_hash, window_start, count, updated_at) "
                    "VALUES (?, ?, 1, ?) "
                    "ON CONFLICT(bucket_hash) DO UPDATE SET "
                    "window_start = excluded.window_start, count = 1, "
                    "updated_at = excluded.updated_at",
                    (bucket_hash, _iso(now), _iso(now)),
                )
                return True
            if int(row["count"]) >= limit:
                return False
            conn.execute(
                "UPDATE rate_limits SET count = count + 1, "
                "updated_at = ? WHERE bucket_hash = ?",
                (_iso(now), bucket_hash),
            )
            return True

    # -- replay / idempotency ----------------------------------------------

    def claim_request_replay(
        self,
        *,
        device_id: str,
        request_id: str,
        action: str,
        now: datetime,
        ttl: timedelta = timedelta(hours=24),
    ) -> bool:
        """Claim a request ID once per device; False means replay."""

        with self.transaction() as conn:
            # Only this key: a global expired-row sweep per claim
            # would make every request pay for the whole table.
            # Periodic prune_expired removes the rest.
            conn.execute(
                "DELETE FROM request_replay WHERE device_id = ? "
                "AND request_id = ? AND expires_at <= ?",
                (device_id, request_id, _iso(now)),
            )
            cursor = conn.execute(
                "INSERT OR IGNORE INTO request_replay "
                "(device_id, request_id, action, seen_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    device_id,
                    request_id,
                    action,
                    _iso(now),
                    _iso(now + ttl),
                ),
            )
            return cursor.rowcount == 1

    def get_idempotency(
        self,
        *,
        device_id: str,
        idempotency_key: str,
        now: datetime,
    ) -> IdempotencyRecord | None:
        # Read-only: an expired row is reported as absent and
        # removed by claim/prune, never by a write per lookup.
        with self.read() as conn:
            row = conn.execute(
                "SELECT * FROM idempotency WHERE device_id = ? "
                "AND idempotency_key = ?",
                (device_id, idempotency_key),
            ).fetchone()
        if row is None or _parse_iso(str(row["expires_at"])) <= now:
            return None
        return self._idempotency_from_row(row)

    def claim_idempotency(
        self,
        *,
        device_id: str,
        idempotency_key: str,
        request_id: str,
        request_hash: str,
        now: datetime,
        ttl: timedelta = timedelta(seconds=120),
    ) -> bool:
        """Claim with a short in-progress lease.

        If the worker crashes, the lease expires and a retry may
        claim again instead of being blocked for a day.
        """

        with self.transaction() as conn:
            conn.execute(
                "DELETE FROM idempotency WHERE device_id = ? "
                "AND idempotency_key = ? AND expires_at <= ?",
                (device_id, idempotency_key, _iso(now)),
            )
            cursor = conn.execute(
                "INSERT OR IGNORE INTO idempotency "
                "(device_id, idempotency_key, request_id, request_hash, "
                "state, status_code, response_json, created_at, "
                "expires_at) VALUES (?, ?, ?, ?, 'in_progress', NULL, "
                "NULL, ?, ?)",
                (
                    device_id,
                    idempotency_key,
                    request_id,
                    request_hash,
                    _iso(now),
                    _iso(now + ttl),
                ),
            )
            return cursor.rowcount == 1

    def complete_idempotency(
        self,
        *,
        device_id: str,
        idempotency_key: str,
        status_code: int,
        response_json: str | None,
        now: datetime | None = None,
        ttl: timedelta = timedelta(hours=24),
        response_hash: str | None = None,
        response_meta: Mapping[str, object] | None = None,
    ) -> None:
        """Complete a claim; chat passes response_json=None so the
        answer text is never stored in plaintext (hash/meta only).
        """

        expires = (now or self._clock()) + ttl
        with self.transaction() as conn:
            conn.execute(
                "UPDATE idempotency SET state = 'completed', "
                "status_code = ?, response_json = ?, "
                "response_hash = ?, response_meta_json = ?, "
                "expires_at = ? "
                "WHERE device_id = ? AND idempotency_key = ?",
                (
                    status_code,
                    response_json,
                    response_hash,
                    json.dumps(
                        dict(response_meta),
                        separators=(",", ":"),
                        sort_keys=True,
                    )
                    if response_meta is not None
                    else None,
                    _iso(expires),
                    device_id,
                    idempotency_key,
                ),
            )

    def release_idempotency(
        self,
        *,
        device_id: str,
        idempotency_key: str,
    ) -> None:
        """Drop an in-progress claim after a failed attempt so a
        realistic retry (new request_id/timestamp) can re-execute;
        errors are never cached for 24 hours."""

        with self.transaction() as conn:
            conn.execute(
                "DELETE FROM idempotency WHERE device_id = ? "
                "AND idempotency_key = ? AND state = 'in_progress'",
                (device_id, idempotency_key),
            )

    @staticmethod
    def _idempotency_from_row(row: sqlite3.Row) -> IdempotencyRecord:
        return IdempotencyRecord(
            device_id=str(row["device_id"]),
            idempotency_key=str(row["idempotency_key"]),
            request_id=str(row["request_id"]),
            request_hash=str(row["request_hash"]),
            state=str(row["state"]),
            status_code=(
                int(row["status_code"])
                if row["status_code"] is not None
                else None
            ),
            response_json=row["response_json"],
            created_at=_parse_iso(str(row["created_at"])),
            expires_at=_parse_iso(str(row["expires_at"])),
            response_hash=row["response_hash"],
            response_meta=(
                json.loads(str(row["response_meta_json"]))
                if row["response_meta_json"]
                else None
            ),
        )

    # -- approval requests / bindings (persistent inbox) ---------------

    def upsert_approval_request(
        self,
        *,
        request_id: str,
        fingerprint: str,
        request_json: str,
        status: str,
        origin: str,
        created_at: datetime,
        expires_at: datetime,
        now: datetime,
    ) -> None:
        with self.transaction() as conn:
            self.upsert_approval_request_conn(
                conn,
                request_id=request_id,
                fingerprint=fingerprint,
                request_json=request_json,
                status=status,
                origin=origin,
                created_at=created_at,
                expires_at=expires_at,
                now=now,
            )

    def upsert_approval_request_conn(
        self,
        conn: sqlite3.Connection,
        *,
        request_id: str,
        fingerprint: str,
        request_json: str,
        status: str,
        origin: str,
        created_at: datetime,
        expires_at: datetime,
        now: datetime,
    ) -> None:
        conn.execute(
            "INSERT INTO approval_requests (request_id, fingerprint, "
            "request_json, status, origin, created_at, expires_at, "
            "updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(request_id) DO UPDATE SET "
            "status = excluded.status, "
            "updated_at = excluded.updated_at "
            "WHERE approval_requests.fingerprint = excluded.fingerprint",
            (
                request_id,
                fingerprint,
                request_json,
                status,
                origin,
                _iso(created_at),
                _iso(expires_at),
                _iso(now),
            ),
        )
        row = conn.execute(
            "SELECT fingerprint FROM approval_requests "
            "WHERE request_id = ?",
            (request_id,),
        ).fetchone()
        if row is None or str(row["fingerprint"]) != fingerprint:
            raise ApkStoreError(
                "approval request fingerprint conflict."
            )

    def set_approval_request_status(
        self,
        request_id: str,
        status: str,
        *,
        now: datetime,
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                "UPDATE approval_requests SET status = ?, "
                "updated_at = ? WHERE request_id = ?",
                (status, _iso(now), request_id),
            )

    def expire_approval_requests(
        self,
        request_ids: Sequence[str],
        *,
        now: datetime,
    ) -> int:
        """Expire many requests in one transaction (status sync)."""

        if not request_ids:
            return 0
        with self.transaction() as conn:
            cursor = conn.executemany(
                "UPDATE approval_requests SET status = 'expired', "
                "updated_at = ? WHERE request_id = ? AND status IN "
                "('pending', 'approved')",
                [(_iso(now), request_id) for request_id in request_ids],
            )
            return cursor.rowcount

    def clear_orphan_approval_decisions(
        self,
        request_ids: Sequence[str],
    ) -> int:
        """Delete orphan decisions + one summary audit, atomically."""

        if not request_ids:
            return 0
        with self.transaction() as conn:
            deleted = 0
            for request_id in request_ids:
                deleted += conn.execute(
                    "DELETE FROM approval_decisions "
                    "WHERE approval_request_id = ?",
                    (request_id,),
                ).rowcount
            if deleted:
                self._append_audit_conn(
                    conn,
                    event_type="approval_orphan_decisions_cleared",
                    actor_id="local-system",
                    device_id=None,
                    request_id=None,
                    details={"cleared_count": deleted},
                )
            return deleted

    def apply_approval_recovery(
        self,
        *,
        revoke_request_ids: Sequence[str],
        revoke_binding_request_ids: Sequence[str],
        decision_records: Sequence[ApprovalDecisionRecord],
        now: datetime,
    ) -> int:
        """Repair state/binding/decision divergence in one unit.

        Used when a crash in an older build left an approved
        request without an active binding (revoked, fail closed),
        a pending request with a binding (revoked), or a decided
        request whose decision row was never recorded
        (reconstructed from its binding).
        """

        if not (
            revoke_request_ids
            or revoke_binding_request_ids
            or decision_records
        ):
            return 0
        changed = 0
        with self.transaction() as conn:
            for request_id in revoke_request_ids:
                changed += conn.execute(
                    "UPDATE approval_requests SET status = 'revoked', "
                    "updated_at = ? WHERE request_id = ? AND status "
                    "IN ('pending', 'approved')",
                    (_iso(now), request_id),
                ).rowcount
            for request_id in revoke_binding_request_ids:
                changed += conn.execute(
                    "UPDATE approval_bindings SET status = 'revoked' "
                    "WHERE request_id = ? AND status = 'active'",
                    (request_id,),
                ).rowcount
            for record in decision_records:
                changed += conn.execute(
                    "INSERT OR IGNORE INTO approval_decisions "
                    "(approval_request_id, fingerprint, device_id, "
                    "decision, resulting_status, decided_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        record.approval_request_id,
                        record.fingerprint,
                        record.device_id,
                        record.decision,
                        record.resulting_status,
                        _iso(record.decided_at),
                    ),
                ).rowcount
            if changed:
                self._append_audit_conn(
                    conn,
                    event_type="approval_state_recovered",
                    actor_id="local-system",
                    device_id=None,
                    request_id=None,
                    details={"recovered_count": changed},
                )
        return changed

    def get_approval_request(
        self, request_id: str
    ) -> ApprovalRequestRecord | None:
        with self.read() as conn:
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            return None
        return ApprovalRequestRecord(
            request_id=str(row["request_id"]),
            fingerprint=str(row["fingerprint"]),
            request_json=str(row["request_json"]),
            status=str(row["status"]),
            origin=str(row["origin"]),
            created_at=_parse_iso(str(row["created_at"])),
            expires_at=_parse_iso(str(row["expires_at"])),
            updated_at=_parse_iso(str(row["updated_at"])),
        )

    def list_approval_requests(
        self,
    ) -> tuple[ApprovalRequestRecord, ...]:
        with self.read() as conn:
            rows = conn.execute(
                "SELECT * FROM approval_requests "
                "ORDER BY created_at, request_id"
            ).fetchall()
        return tuple(
            ApprovalRequestRecord(
                request_id=str(row["request_id"]),
                fingerprint=str(row["fingerprint"]),
                request_json=str(row["request_json"]),
                status=str(row["status"]),
                origin=str(row["origin"]),
                created_at=_parse_iso(str(row["created_at"])),
                expires_at=_parse_iso(str(row["expires_at"])),
                updated_at=_parse_iso(str(row["updated_at"])),
            )
            for row in rows
        )

    def upsert_approval_binding(
        self,
        *,
        approval_id: str,
        request_id: str,
        fingerprint: str,
        approver_id: str,
        capability: str,
        target: str,
        decision: str,
        status: str,
        created_at: datetime,
        expires_at: datetime | None,
        consumed_at: datetime | None,
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO approval_bindings (approval_id, "
                "request_id, fingerprint, approver_id, capability, "
                "target, decision, status, created_at, expires_at, "
                "consumed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(request_id) DO UPDATE SET "
                "approval_id = excluded.approval_id, "
                "fingerprint = excluded.fingerprint, "
                "approver_id = excluded.approver_id, "
                "capability = excluded.capability, "
                "target = excluded.target, "
                "decision = excluded.decision, "
                "status = excluded.status, "
                "created_at = excluded.created_at, "
                "expires_at = excluded.expires_at, "
                "consumed_at = excluded.consumed_at",
                (
                    approval_id,
                    request_id,
                    fingerprint,
                    approver_id,
                    capability,
                    target,
                    decision,
                    status,
                    _iso(created_at),
                    _iso(expires_at) if expires_at else None,
                    _iso(consumed_at) if consumed_at else None,
                ),
            )

    def list_approval_bindings(
        self,
    ) -> tuple[ApprovalBindingRecord, ...]:
        with self.read() as conn:
            rows = conn.execute(
                "SELECT * FROM approval_bindings ORDER BY created_at"
            ).fetchall()
        return tuple(
            ApprovalBindingRecord(
                approval_id=str(row["approval_id"]),
                request_id=str(row["request_id"]),
                fingerprint=str(row["fingerprint"]),
                approver_id=str(row["approver_id"]),
                capability=str(row["capability"]),
                target=str(row["target"]),
                decision=str(row["decision"]),
                status=str(row["status"]),
                created_at=_parse_iso(str(row["created_at"])),
                expires_at=(
                    _parse_iso(str(row["expires_at"]))
                    if row["expires_at"]
                    else None
                ),
                consumed_at=(
                    _parse_iso(str(row["consumed_at"]))
                    if row["consumed_at"]
                    else None
                ),
            )
            for row in rows
        )

    def delete_approval_decision(self, approval_request_id: str) -> bool:
        """Remove an orphan decision row (no live request/binding)."""

        with self.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM approval_decisions "
                "WHERE approval_request_id = ?",
                (approval_request_id,),
            )
            return cursor.rowcount == 1

    def pending_approval_count(self, now: datetime) -> int:
        with self.read() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM approval_requests "
                "WHERE status = 'pending' AND expires_at > ?",
                (_iso(now),),
            ).fetchone()
        return int(row[0])

    # -- approval decisions ---------------------------------------------------

    def get_approval_decision(
        self,
        approval_request_id: str,
    ) -> ApprovalDecisionRecord | None:
        with self.read() as conn:
            row = conn.execute(
                "SELECT * FROM approval_decisions "
                "WHERE approval_request_id = ?",
                (approval_request_id,),
            ).fetchone()
        if row is None:
            return None
        return ApprovalDecisionRecord(
            approval_request_id=str(row["approval_request_id"]),
            fingerprint=str(row["fingerprint"]),
            device_id=str(row["device_id"]),
            decision=str(row["decision"]),
            resulting_status=str(row["resulting_status"]),
            decided_at=_parse_iso(str(row["decided_at"])),
        )

    def record_approval_decision(
        self,
        *,
        approval_request_id: str,
        fingerprint: str,
        device_id: str,
        decision: str,
        resulting_status: str,
        now: datetime,
    ) -> bool:
        with self.transaction() as conn:
            cursor = conn.execute(
                "INSERT INTO approval_decisions "
                "(approval_request_id, fingerprint, device_id, decision, "
                "resulting_status, decided_at) VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(approval_request_id) DO UPDATE SET "
                "fingerprint = excluded.fingerprint, "
                "device_id = excluded.device_id, "
                "decision = excluded.decision, "
                "resulting_status = excluded.resulting_status, "
                "decided_at = excluded.decided_at "
                "WHERE excluded.decision = 'revoke'",
                (
                    approval_request_id,
                    fingerprint,
                    device_id,
                    decision,
                    resulting_status,
                    _iso(now),
                ),
            )
            return cursor.rowcount == 1

    # -- maintenance / backup check -------------------------------------------

    def prune_expired(self, now: datetime) -> dict[str, int]:
        """Remove expired transient rows; audit and devices are kept."""

        counts: dict[str, int] = {}
        with self.transaction() as conn:
            statements = {
                "pairing_codes": (
                    "DELETE FROM pairing_codes WHERE expires_at <= ?",
                    now - timedelta(days=1),
                ),
                "access_tokens": (
                    "DELETE FROM access_tokens WHERE expires_at <= ? "
                    "OR family_id IN (SELECT family_id FROM "
                    "session_families WHERE "
                    "absolute_expires_at <= ?)",
                    now,
                ),
                "request_replay": (
                    "DELETE FROM request_replay WHERE expires_at <= ?",
                    now,
                ),
                "idempotency": (
                    "DELETE FROM idempotency WHERE expires_at <= ?",
                    now,
                ),
                "approval_nonces": (
                    "DELETE FROM approval_nonces WHERE expires_at <= ?",
                    now,
                ),
                "rate_limits": (
                    "DELETE FROM rate_limits WHERE updated_at <= ?",
                    now - timedelta(days=1),
                ),
                "refresh_grace": (
                    "UPDATE refresh_tokens SET grace_ciphertext = NULL, "
                    "grace_expires_at = NULL "
                    "WHERE grace_expires_at IS NOT NULL "
                    "AND grace_expires_at <= ?",
                    now,
                ),
                "approval_requests_expired": (
                    "UPDATE approval_requests SET status = 'expired', "
                    "updated_at = ? WHERE status IN "
                    "('pending', 'approved') AND expires_at <= ?",
                    now,
                ),
            }
            for name, (sql, cutoff) in statements.items():
                if name == "approval_requests_expired":
                    counts[name] = conn.execute(
                        sql, (_iso(now), _iso(cutoff))
                    ).rowcount
                elif name == "access_tokens":
                    counts[name] = conn.execute(
                        sql, (_iso(cutoff), _iso(cutoff))
                    ).rowcount
                else:
                    counts[name] = conn.execute(
                        sql, (_iso(cutoff),)
                    ).rowcount
            # Refresh tokens: a *used* token is reuse-detection
            # evidence and is kept until its family reaches
            # absolute expiry or is revoked (grace cleared above).
            # Unused tokens die with the family's idle expiry.
            counts["refresh_tokens"] = conn.execute(
                "DELETE FROM refresh_tokens WHERE family_id IN "
                "(SELECT family_id FROM session_families WHERE "
                "absolute_expires_at <= ? OR (revoked_at IS NOT NULL "
                "AND revoked_at <= ?)) OR (used_at IS NULL AND "
                "expires_at <= ? AND family_id IN (SELECT family_id "
                "FROM session_families WHERE "
                "idle_expires_at <= ?))",
                (
                    _iso(now),
                    _iso(now - timedelta(days=1)),
                    _iso(now),
                    _iso(now),
                ),
            ).rowcount
            counts["session_families"] = conn.execute(
                "DELETE FROM session_families WHERE "
                "(absolute_expires_at <= ? OR (revoked_at IS NOT NULL "
                "AND revoked_at <= ?)) AND family_id NOT IN "
                "(SELECT family_id FROM refresh_tokens) AND "
                "family_id NOT IN (SELECT family_id FROM "
                "access_tokens)",
                (_iso(now), _iso(now - timedelta(days=1))),
            ).rowcount
            # Terminal approval data is bounded: drop rows older
            # than 30 days (bindings/decisions first for FK order).
            old_cutoff = _iso(now - timedelta(days=30))
            counts["approval_bindings"] = conn.execute(
                "DELETE FROM approval_bindings WHERE request_id IN "
                "(SELECT request_id FROM approval_requests WHERE "
                "status IN ('denied', 'expired', 'revoked', "
                "'completed', 'failed') AND updated_at <= ?)",
                (old_cutoff,),
            ).rowcount
            counts["approval_decisions"] = conn.execute(
                "DELETE FROM approval_decisions WHERE "
                "approval_request_id IN (SELECT request_id FROM "
                "approval_requests WHERE status IN ('denied', "
                "'expired', 'revoked', 'completed', 'failed') "
                "AND updated_at <= ?)",
                (old_cutoff,),
            ).rowcount
            counts["approval_requests"] = conn.execute(
                "DELETE FROM approval_requests WHERE status IN "
                "('denied', 'expired', 'revoked', 'completed', "
                "'failed') AND updated_at <= ?",
                (old_cutoff,),
            ).rowcount
        return counts

    def backup_check(self) -> dict[str, object]:
        """Verify integrity, audit chain, WAL state, and permissions.

        ``ok`` requires the database file, its directory, and any
        WAL/SHM sidecars to be owner-only, plus a successful WAL
        checkpoint so a directory copy is complete.
        """

        with self._lock:
            conn = self._connection()
            checkpoint = conn.execute(
                "PRAGMA wal_checkpoint(TRUNCATE)"
            ).fetchone()
            result = _check_connection(conn)
        busy = int(checkpoint[0]) if checkpoint else 1
        result["wal_checkpoint_busy"] = busy
        result["path"] = str(self._path)
        result["owner_only"] = _is_owner_only(self._path)
        result["directory_owner_only"] = _is_owner_only(
            self._path.parent
        )
        sidecars_ok = True
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{self._path}{suffix}")
            if sidecar.exists() and (
                sidecar.is_symlink() or not _is_owner_only(sidecar)
            ):
                sidecars_ok = False
        result["wal_shm_owner_only"] = sidecars_ok
        result["ok"] = bool(
            result["ok"]
            and result["owner_only"]
            and result["directory_owner_only"]
            and sidecars_ok
            and busy == 0
        )
        return result


def _audit_event_hash(
    *,
    prev_hash: str,
    event_id: str,
    timestamp: str,
    event_type: str,
    actor_id: str,
    device_id: str,
    request_id: str,
    details_json: str,
) -> str:
    """Unambiguous hash material: canonical JSON field list."""

    material = json.dumps(
        [
            prev_hash,
            event_id,
            timestamp,
            event_type,
            actor_id,
            device_id,
            request_id,
            details_json,
        ],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(material.encode()).hexdigest()


def _verify_chain(conn: sqlite3.Connection) -> tuple[bool, int]:
    rows = conn.execute(
        "SELECT * FROM audit_events ORDER BY seq ASC"
    ).fetchall()
    prev_hash = _AUDIT_GENESIS
    for row in rows:
        if str(row["prev_hash"]) != prev_hash:
            return False, len(rows)
        fields = {
            "prev_hash": prev_hash,
            "event_id": str(row["event_id"]),
            "timestamp": str(row["timestamp"]),
            "event_type": str(row["event_type"]),
            "actor_id": str(row["actor_id"] or ""),
            "device_id": str(row["device_id"] or ""),
            "request_id": str(row["request_id"] or ""),
            "details_json": str(row["details_json"]),
        }
        expected = _audit_event_hash(**fields)
        if expected != str(row["event_hash"]):
            # Pre-v2 events used an ambiguous "|"-joined material;
            # accept that form only when it matches exactly, so old
            # chains stay verifiable after migration.
            legacy = hashlib.sha256(
                "|".join(fields.values()).encode()
            ).hexdigest()
            if legacy != str(row["event_hash"]):
                return False, len(rows)
            expected = legacy
        prev_hash = expected
    return True, len(rows)


def _check_connection(
    conn: sqlite3.Connection,
    *,
    allow_older_schema: bool = False,
) -> dict[str, object]:
    integrity = str(
        conn.execute("PRAGMA integrity_check").fetchone()[0]
    )
    fk_violations = len(conn.execute("PRAGMA foreign_key_check").fetchall())
    version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    chain_ok, audit_count = _verify_chain(conn)
    device_count = int(
        conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    )
    schema_ok = version == SCHEMA_VERSION or (
        allow_older_schema and 1 <= version < SCHEMA_VERSION
    )
    ok = (
        integrity == "ok"
        and fk_violations == 0
        and schema_ok
        and chain_ok
    )
    return {
        "ok": ok,
        "integrity": integrity,
        "foreign_key_violations": fk_violations,
        "schema_version": version,
        "migration_required": version < SCHEMA_VERSION,
        "audit_chain_valid": chain_ok,
        "audit_events": audit_count,
        "devices": device_count,
    }


def _is_owner_only(path: Path) -> bool:
    try:
        info = path.stat()
    except OSError:
        return False
    return stat.S_IMODE(info.st_mode) & 0o077 == 0


def check_database_file(path: Path) -> dict[str, object]:
    """Read-only verification of a copied/backup database file.

    ``ok`` requires owner-only file AND directory permissions and
    a checkpointed database (no non-empty WAL sidecar, which would
    mean the copy may be incomplete).  This checks the database
    file only; certificate/settings completeness of a whole data
    directory is reported separately by the CLI.
    """

    if path.is_symlink() or not path.is_file():
        return {"ok": False, "error": "backup file is not a regular file"}
    wal = Path(f"{path}-wal")
    wal_present = wal.is_file() and wal.stat().st_size > 0
    uri = "file:" + quote(str(path.resolve())) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        # A pre-migration backup is restorable: opening it with
        # the server migrates (and scrubs) it.  Report that
        # explicitly instead of calling the backup invalid.
        result = _check_connection(conn, allow_older_schema=True)
    except sqlite3.Error:
        return {"ok": False, "error": "backup file is not a valid database"}
    finally:
        conn.close()
    result["path"] = str(path)
    result["owner_only"] = _is_owner_only(path)
    result["directory_owner_only"] = _is_owner_only(path.parent)
    result["wal_sidecar_present"] = wal_present
    result["backup_scope"] = "database_file_only"
    result["complete_directory_backup"] = False
    result["ok"] = bool(
        result["ok"]
        and result["owner_only"]
        and result["directory_owner_only"]
        and not wal_present
    )
    return result
