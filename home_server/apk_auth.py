"""Pairing, device, and token lifecycle for the APK backend.

Pairing codes carry 128 bits of entropy, live at most five minutes,
are single-use, and are rate-limited per client address.  The global
bucket counts *failures only* (reserved in memory, persisted on
failure): wrong guesses never lock out the legitimate code, because
a demonstrably valid code bypasses the exhausted global failure
bucket while further wrong guesses are rejected without a database
write.  With 128 bits the failure bound is the brute-force bound,
and a per-code lockout would let any LAN client kill pairing with a
handful of bad guesses.  Codes are bound to the certificate
fingerprint marker current at creation; rotation clears the marker
and revokes codes, so a code created concurrently with rotation
cannot survive with the old fingerprint.
Access tokens live 5-15 minutes.  Refresh tokens rotate on every
use; presenting an already-rotated refresh token revokes the whole
session family (reuse detection), except for a very short grace
window where a legitimate retry whose response was lost receives
the identical successor pair (stored only as ciphertext keyed by
the presented old token).  Only hashes are stored server-side.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import unicodedata
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hmac import compare_digest
from uuid import uuid4

from home_server.apk_contracts import (
    DEFAULT_SCOPES,
    PROTOCOL_VERSION,
    ApkApiError,
    ApkErrorCode,
    ApkScope,
    AuthenticatedPrincipal,
    DeviceRecord,
    TokenPair,
)
from home_server.apk_store import ApkStore, hash_secret


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value)


@dataclass(frozen=True, slots=True)
class AuthConfig:
    access_ttl: timedelta = timedelta(minutes=10)
    refresh_idle_ttl: timedelta = timedelta(days=7)
    refresh_absolute_ttl: timedelta = timedelta(days=30)
    pairing_ttl: timedelta = timedelta(minutes=5)
    pairing_rate_per_ip: int = 10
    pairing_rate_global: int = 30
    refresh_rate_per_ip: int = 30
    refresh_rate_global: int = 120
    rate_window: timedelta = timedelta(minutes=5)
    approval_nonce_ttl: timedelta = timedelta(minutes=2)
    refresh_grace: timedelta = timedelta(seconds=15)

    def __post_init__(self) -> None:
        if not timedelta(minutes=5) <= self.access_ttl <= timedelta(
            minutes=15
        ):
            raise ValueError("access token TTL must be 5-15 minutes.")
        if self.refresh_idle_ttl <= timedelta(0):
            raise ValueError("refresh idle TTL must be positive.")
        if self.refresh_absolute_ttl < self.refresh_idle_ttl:
            raise ValueError(
                "refresh absolute TTL must cover the idle TTL."
            )
        if not timedelta(0) < self.pairing_ttl <= timedelta(minutes=5):
            raise ValueError("pairing TTL must be at most 5 minutes.")
        if (
            self.pairing_rate_per_ip <= 0
            or self.pairing_rate_global <= 0
            or self.refresh_rate_per_ip <= 0
            or self.refresh_rate_global <= 0
        ):
            raise ValueError("rate limits must be positive.")
        if not timedelta(0) < self.refresh_grace <= timedelta(
            seconds=60
        ):
            raise ValueError(
                "refresh grace must be positive and at most 60s."
            )


def _pairing_failed() -> ApkApiError:
    # One generic error: do not distinguish wrong/expired/used codes.
    return ApkApiError(
        status=401,
        code=ApkErrorCode.UNAUTHORIZED,
        message="Pairing failed.",
    )


def _rate_limited() -> ApkApiError:
    return ApkApiError(
        status=429,
        code=ApkErrorCode.RATE_LIMITED,
        message="Too many attempts. Try again later.",
    )


class _MemoryRateLimiter:
    """Bounded in-process pre-limiter in front of persistent buckets.

    Hard-capped with expired-then-oldest eviction; global buckets
    are never evicted.  Callers peek/reserve the global bucket
    before consuming a per-IP bucket, so a flood from many
    addresses creates no per-IP entry once the global bound is
    reached, and the dict cannot grow without bound.
    """

    def __init__(self, *, max_entries: int = 1024) -> None:
        self._lock = threading.Lock()
        self._buckets: OrderedDict[
            str, tuple[datetime, int, datetime, timedelta]
        ] = OrderedDict()
        self._max_entries = max_entries

    @staticmethod
    def _is_global(bucket: str) -> bool:
        return bucket.endswith(":global")

    def _evict_for_new(self, *, now: datetime, protected: str) -> bool:
        while len(self._buckets) >= self._max_entries:
            victim = next(
                (
                    key
                    for key, (start, _count, _seen, window)
                    in self._buckets.items()
                    if key != protected
                    and not self._is_global(key)
                    and start + window <= now
                ),
                None,
            )
            if victim is None:
                victim = next(
                    (
                        key
                        for key in self._buckets
                        if key != protected
                        and not self._is_global(key)
                    ),
                    None,
                )
            if victim is None:
                return False
            self._buckets.pop(victim, None)
        return True

    def peek(
        self,
        bucket: str,
        *,
        limit: int,
        window: timedelta,
        now: datetime,
    ) -> bool:
        """True when a slot is available; creates no entry."""

        with self._lock:
            entry = self._buckets.get(bucket)
            if entry is None:
                return True
            start, count, _seen, _window = entry
            if start + window <= now:
                return True
            return count < limit

    def consume(
        self,
        bucket: str,
        *,
        limit: int,
        window: timedelta,
        now: datetime,
    ) -> bool:
        with self._lock:
            entry = self._buckets.get(bucket)
            if entry is None:
                if not self._evict_for_new(now=now, protected=bucket):
                    return False
                start, count = now, 0
            else:
                start, count, _seen, _window = entry
                if start + window <= now:
                    start, count = now, 0
            if count >= limit:
                self._buckets[bucket] = (start, count, now, window)
                self._buckets.move_to_end(bucket)
                return False
            self._buckets[bucket] = (start, count + 1, now, window)
            self._buckets.move_to_end(bucket)
            return True

    # Backwards-compatible name.
    def allow(
        self,
        bucket: str,
        *,
        limit: int,
        window: timedelta,
        now: datetime,
    ) -> bool:
        return self.consume(
            bucket, limit=limit, window=window, now=now
        )

    def release(
        self,
        bucket: str,
        *,
        window: timedelta,
        now: datetime,
    ) -> None:
        """Return a reserved slot (e.g. pairing success)."""

        with self._lock:
            entry = self._buckets.get(bucket)
            if entry is None:
                return
            start, count, _seen, _window = entry
            if start + window <= now or count <= 0:
                return
            self._buckets[bucket] = (start, count - 1, now, window)


def _grace_encrypt(old_token: str, plaintext: bytes) -> str:
    """Encrypt the successor pair under a key derived from the old
    refresh token (256-bit secret only the legitimate holder and a
    thief of that exact token know).  The database alone cannot
    decrypt it.  Encrypt-then-MAC with an HMAC keystream."""

    key = hashlib.sha256(
        f"alcyone-apk:refresh-grace:{old_token}".encode()
    ).digest()
    nonce = secrets.token_bytes(16)
    stream = b""
    counter = 0
    while len(stream) < len(plaintext):
        stream += hmac.new(
            key, nonce + counter.to_bytes(4, "big"), hashlib.sha256
        ).digest()
        counter += 1
    ciphertext = bytes(
        byte ^ stream[index] for index, byte in enumerate(plaintext)
    )
    tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + ciphertext).decode()


def _grace_decrypt(old_token: str, encoded: str) -> bytes | None:
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        return None
    if len(raw) < 48:
        return None
    nonce, tag, ciphertext = raw[:16], raw[16:48], raw[48:]
    key = hashlib.sha256(
        f"alcyone-apk:refresh-grace:{old_token}".encode()
    ).digest()
    expected = hmac.new(
        key, nonce + ciphertext, hashlib.sha256
    ).digest()
    if not compare_digest(tag, expected):
        return None
    stream = b""
    counter = 0
    while len(stream) < len(ciphertext):
        stream += hmac.new(
            key, nonce + counter.to_bytes(4, "big"), hashlib.sha256
        ).digest()
        counter += 1
    return bytes(
        byte ^ stream[index] for index, byte in enumerate(ciphertext)
    )


def normalize_pairing_code(value: str) -> str:
    """Accept the displayed grouped code with or without separators."""

    return "".join(
        char for char in value.strip().lower() if char.isalnum()
    )


def format_pairing_code(raw_hex: str) -> str:
    return "-".join(
        raw_hex[index : index + 4]
        for index in range(0, len(raw_hex), 4)
    )


def sanitize_device_name(value: str) -> str:
    """Normalize a client-supplied device name for storage/audit."""

    text = "".join(
        " "
        if unicodedata.category(char) in {"Cc", "Cf", "Cs"}
        else char
        for char in value
    )
    text = re.sub(r"\s+", " ", text).strip()[:80]
    return text or "unknown-device"


def sanitize_app_version(value: str) -> str:
    """Keep only a plausible version string; anything else is dropped."""

    text = value.strip()[:32]
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", text) is None:
        return "unknown"
    return text


class ApkAuthService:
    def __init__(
        self,
        store: ApkStore,
        *,
        config: AuthConfig | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._store = store
        self._config = config or AuthConfig()
        self._clock = clock
        self._memory_limiter = _MemoryRateLimiter()

    @property
    def config(self) -> AuthConfig:
        return self._config

    # -- pairing ---------------------------------------------------------

    def create_pairing_code(
        self,
        *,
        scopes: tuple[ApkScope, ...] = DEFAULT_SCOPES,
        ttl: timedelta | None = None,
        certificate_fingerprint: str | None = None,
    ) -> tuple[str, datetime]:
        """Create a locally-displayed single-use pairing code.

        Any previous unused code is revoked so at most one pairing
        offer is live at a time.  Returns the grouped display code;
        only its hash is stored and it is never audited.  When the
        caller loaded a certificate fingerprint for the offer, it
        must still match the persistent marker inside the creation
        transaction; a concurrent rotation therefore makes creation
        fail instead of producing a surviving old-fingerprint code.
        """

        effective_ttl = ttl or self._config.pairing_ttl
        if not timedelta(0) < effective_ttl <= timedelta(minutes=5):
            raise ValueError("pairing TTL must be at most 5 minutes.")
        if not scopes:
            raise ValueError("pairing scopes must not be empty.")
        if certificate_fingerprint is not None and re.fullmatch(
            r"[0-9a-f]{64}", certificate_fingerprint
        ) is None:
            raise ValueError("certificate fingerprint is invalid.")
        now = self._clock()
        raw = secrets.token_hex(16)  # 128 bits
        expires_at = now + effective_ttl
        with self._store.transaction() as conn:
            marker_row = conn.execute(
                "SELECT certificate_fingerprint_sha256 "
                "FROM server_identity WHERE id = 1"
            ).fetchone()
            marker = (
                str(marker_row[0])
                if marker_row is not None and marker_row[0] is not None
                else None
            )
            if (
                certificate_fingerprint is not None
                and certificate_fingerprint != marker
            ):
                raise ValueError(
                    "certificate changed while creating the pairing "
                    "offer; run pair again."
                )
            bound_fingerprint = certificate_fingerprint or marker
            conn.execute(
                "UPDATE pairing_codes SET revoked_at = ? "
                "WHERE used_at IS NULL AND revoked_at IS NULL",
                (_iso(now),),
            )
            conn.execute(
                "INSERT INTO pairing_codes (code_hash, scopes_json, "
                "created_at, expires_at, attempts, max_attempts, "
                "certificate_fingerprint_sha256) "
                "VALUES (?, ?, ?, ?, 0, ?, ?)",
                (
                    hash_secret("pairing-code", raw),
                    json.dumps([scope.value for scope in scopes]),
                    _iso(now),
                    _iso(expires_at),
                    # Legacy column: no per-code lockout (see module
                    # docstring); rate limits are the bound.
                    2**31 - 1,
                    bound_fingerprint,
                ),
            )
            self._store.append_audit_conn(
                conn,
                event_type="pairing_code_created",
                actor_id="local-admin",
                details={
                    "scope_count": len(scopes),
                    "ttl_seconds": int(effective_ttl.total_seconds()),
                },
            )
        return format_pairing_code(raw), expires_at

    def _pairing_code_is_live(self, code_hash: str, now: datetime) -> bool:
        """Read-only validity check for the global-failure bypass."""

        with self._store.read() as conn:
            row = conn.execute(
                "SELECT p.used_at, p.revoked_at, p.expires_at, "
                "p.certificate_fingerprint_sha256 AS bound, "
                "s.certificate_fingerprint_sha256 AS marker "
                "FROM pairing_codes p "
                "LEFT JOIN server_identity s ON s.id = 1 "
                "WHERE p.code_hash = ?",
                (code_hash,),
            ).fetchone()
        return bool(
            row is not None
            and row["used_at"] is None
            and row["revoked_at"] is None
            and _parse_iso(str(row["expires_at"])) > now
            and row["bound"] == row["marker"]
        )

    def redeem_pairing(
        self,
        *,
        pairing_code: str,
        device_name: str,
        app_version: str,
        protocol_version: str,
        client_ip: str,
    ) -> TokenPair:
        now = self._clock()
        device_name = sanitize_device_name(device_name)
        app_version = sanitize_app_version(app_version)
        normalized = normalize_pairing_code(pairing_code)
        code_hash = hash_secret("pairing-code", normalized)
        window = self._config.rate_window
        global_bucket = "pairing:global"  # failure-only; legacy name kept
        # Global failure bucket first, before any per-IP entry is
        # created.  Reserve a memory slot; success releases it,
        # failure keeps it and persists it.  Once exhausted, only
        # a demonstrably live code may proceed (per-IP limits
        # still apply); wrong guesses get 429 with no DB write.
        reserved = False
        global_exhausted = not self._memory_limiter.peek(
            global_bucket,
            limit=self._config.pairing_rate_global,
            window=window,
            now=now,
        ) or self._store.rate_limit_exhausted(
            bucket=global_bucket,
            limit=self._config.pairing_rate_global,
            window=window,
            now=now,
        )
        if global_exhausted:
            if len(normalized) != 32 or not self._pairing_code_is_live(
                code_hash, now
            ):
                self._store.append_audit_sampled(
                    event_type="pairing_rate_limited",
                    sample_key=f"pairing_rate_limited:{client_ip}",
                    details={"client_ip": client_ip},
                )
                raise _rate_limited()
        else:
            reserved = self._memory_limiter.consume(
                global_bucket,
                limit=self._config.pairing_rate_global,
                window=window,
                now=now,
            )
            if not reserved and (
                len(normalized) != 32
                or not self._pairing_code_is_live(code_hash, now)
            ):
                # Lost a concurrent race for the last slot; treat
                # like the exhausted path above.
                raise _rate_limited()
        try:
            if not self._memory_limiter.consume(
                f"pairing:ip:{client_ip}",
                limit=self._config.pairing_rate_per_ip,
                window=window,
                now=now,
            ) or not self._store.consume_rate_limit(
                bucket=f"pairing:ip:{client_ip}",
                limit=self._config.pairing_rate_per_ip,
                window=window,
                now=now,
            ):
                if reserved:
                    self._memory_limiter.release(
                        global_bucket, window=window, now=now
                    )
                    reserved = False
                self._store.append_audit_sampled(
                    event_type="pairing_rate_limited",
                    sample_key=f"pairing_rate_limited:{client_ip}",
                    details={"client_ip": client_ip},
                )
                raise _rate_limited()

            outcome: TokenPair | ApkApiError
            with self._store.transaction() as conn:
                row = conn.execute(
                    "SELECT p.*, s.certificate_fingerprint_sha256 "
                    "AS marker FROM pairing_codes p "
                    "LEFT JOIN server_identity s ON s.id = 1 "
                    "WHERE p.code_hash = ?",
                    (code_hash,),
                ).fetchone()
                valid = (
                    row is not None
                    and row["used_at"] is None
                    and row["revoked_at"] is None
                    and _parse_iso(str(row["expires_at"])) > now
                    and len(normalized) == 32
                    and row["certificate_fingerprint_sha256"]
                    == row["marker"]
                )
                if not valid:
                    # No per-code lockout: wrong guesses from any
                    # address must not kill the legitimate code.
                    outcome = _pairing_failed()
                else:
                    assert row is not None
                    scopes = tuple(
                        ApkScope(value)
                        for value in json.loads(str(row["scopes_json"]))
                    )
                    conn.execute(
                        "UPDATE pairing_codes SET used_at = ? "
                        "WHERE code_hash = ?",
                        (_iso(now), code_hash),
                    )
                    device_id = f"device-{uuid4().hex}"
                    conn.execute(
                        "INSERT INTO devices (device_id, name, "
                        "scopes_json, status, app_version, "
                        "protocol_version, created_at, last_seen_at) "
                        "VALUES (?, ?, ?, 'authorized', ?, ?, ?, ?)",
                        (
                            device_id,
                            device_name,
                            json.dumps(
                                [scope.value for scope in scopes]
                            ),
                            app_version,
                            protocol_version,
                            _iso(now),
                            _iso(now),
                        ),
                    )
                    pair = self._create_family(
                        conn, device_id, scopes, now
                    )
                    self._store.append_audit_conn(
                        conn,
                        event_type="device_paired",
                        actor_id=pair_device_actor(device_id),
                        device_id=device_id,
                        details={
                            "device_name": device_name,
                            "app_version": app_version,
                            "scope_count": len(scopes),
                        },
                    )
                    outcome = pair
        except BaseException:
            if reserved:
                # Per-IP rejection already released above; other
                # failures before an outcome must not leak the
                # reservation.  A pairing failure outcome is not
                # an exception here and keeps its slot below.
                self._memory_limiter.release(
                    global_bucket, window=window, now=now
                )
            raise
        if isinstance(outcome, ApkApiError):
            # Persist the failure against the global bucket
            # (bounded: at most pairing_rate_global writes per
            # window, then wrong guesses are rejected read-only).
            self._store.consume_rate_limit(
                bucket=global_bucket,
                limit=self._config.pairing_rate_global,
                window=window,
                now=now,
            )
            self._store.append_audit_sampled(
                event_type="pairing_failed",
                sample_key=f"pairing_failed:{client_ip}",
                details={"client_ip": client_ip},
            )
            raise outcome
        if reserved:
            self._memory_limiter.release(
                global_bucket, window=window, now=now
            )
        return outcome

    # -- token issuance ------------------------------------------------------

    def _create_family(
        self,
        conn: sqlite3.Connection,
        device_id: str,
        scopes: tuple[ApkScope, ...],
        now: datetime,
    ) -> TokenPair:
        family_id = f"family-{uuid4().hex}"
        absolute_expires = now + self._config.refresh_absolute_ttl
        idle_expires = min(
            now + self._config.refresh_idle_ttl, absolute_expires
        )
        conn.execute(
            "INSERT INTO session_families (family_id, device_id, "
            "created_at, absolute_expires_at, idle_expires_at, "
            "generation) VALUES (?, ?, ?, ?, ?, 0)",
            (
                family_id,
                device_id,
                _iso(now),
                _iso(absolute_expires),
                _iso(idle_expires),
            ),
        )
        return self._issue_tokens(
            conn,
            device_id=device_id,
            family_id=family_id,
            scopes=scopes,
            generation=0,
            refresh_expires_at=idle_expires,
            now=now,
        )

    def _issue_tokens(
        self,
        conn: sqlite3.Connection,
        *,
        device_id: str,
        family_id: str,
        scopes: tuple[ApkScope, ...],
        generation: int,
        refresh_expires_at: datetime,
        now: datetime,
    ) -> TokenPair:
        access_token = f"alcyone_at_{secrets.token_urlsafe(32)}"
        refresh_token = f"alcyone_rt_{secrets.token_urlsafe(32)}"
        access_expires = now + self._config.access_ttl
        conn.execute(
            "INSERT INTO access_tokens (token_hash, family_id, "
            "device_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (
                hash_secret("access-token", access_token),
                family_id,
                device_id,
                _iso(now),
                _iso(access_expires),
            ),
        )
        conn.execute(
            "INSERT INTO refresh_tokens (token_hash, family_id, "
            "generation, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (
                hash_secret("refresh-token", refresh_token),
                family_id,
                generation,
                _iso(now),
                _iso(refresh_expires_at),
            ),
        )
        return TokenPair(
            device_id=device_id,
            family_id=family_id,
            scopes=scopes,
            access_token=access_token,
            refresh_token=refresh_token,
            access_expires_at=access_expires,
            refresh_expires_at=refresh_expires_at,
        )

    # -- authentication -------------------------------------------------------

    def authenticate(
        self,
        access_token: str,
    ) -> AuthenticatedPrincipal | None:
        if not access_token.startswith("alcyone_at_"):
            return None
        return self.authenticate_token_hash(
            hash_secret("access-token", access_token)
        )

    def authenticate_token_hash(
        self,
        token_hash: str,
    ) -> AuthenticatedPrincipal | None:
        now = self._clock()
        # Read-only lookup: an unknown-token flood must not force
        # write transactions/fsync.  Only the throttled last-seen
        # update below writes.
        with self._store.read() as conn:
            row = conn.execute(
                "SELECT a.expires_at AS access_expires_at, "
                "a.revoked_at AS access_revoked_at, "
                "f.family_id, f.revoked_at AS family_revoked_at, "
                "f.absolute_expires_at, d.* "
                "FROM access_tokens a "
                "JOIN session_families f ON f.family_id = a.family_id "
                "JOIN devices d ON d.device_id = a.device_id "
                "WHERE a.token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            if row["access_revoked_at"] is not None:
                return None
            if row["family_revoked_at"] is not None:
                return None
            if _parse_iso(str(row["access_expires_at"])) <= now:
                return None
            if _parse_iso(str(row["absolute_expires_at"])) <= now:
                return None
            device = ApkStore.device_from_row(row)
            if device.status.value != "authorized":
                return None
            last_seen = device.last_seen_at
            if last_seen is None or now - last_seen > timedelta(
                seconds=60
            ):
                with self._store.transaction() as write_conn:
                    write_conn.execute(
                        "UPDATE devices SET last_seen_at = ? "
                        "WHERE device_id = ?",
                        (_iso(now), device.device_id),
                    )
            return AuthenticatedPrincipal(
                device_id=device.device_id,
                family_id=str(row["family_id"]),
                scopes=device.scopes,
                token_hash=token_hash,
                access_expires_at=_parse_iso(
                    str(row["access_expires_at"])
                ),
            )

    def refresh(
        self,
        *,
        refresh_token: str,
        client_ip: str,
    ) -> TokenPair:
        now = self._clock()
        window = self._config.rate_window
        global_bucket = "refresh-failure:global"
        token_hash = hash_secret("refresh-token", refresh_token)
        # Same failure-only global bound as pairing: global first
        # (no per-IP entry for a many-address flood), a known live
        # token bypasses an exhausted failure bucket, wrong tokens
        # are then rejected without a database write.
        reserved = False
        global_exhausted = not self._memory_limiter.peek(
            global_bucket,
            limit=self._config.refresh_rate_global,
            window=window,
            now=now,
        ) or self._store.rate_limit_exhausted(
            bucket=global_bucket,
            limit=self._config.refresh_rate_global,
            window=window,
            now=now,
        )
        if global_exhausted:
            if not refresh_token.startswith(
                "alcyone_rt_"
            ) or not self._refresh_token_is_known(token_hash, now):
                raise _rate_limited()
        else:
            reserved = self._memory_limiter.consume(
                global_bucket,
                limit=self._config.refresh_rate_global,
                window=window,
                now=now,
            )
            if not reserved and (
                not refresh_token.startswith("alcyone_rt_")
                or not self._refresh_token_is_known(token_hash, now)
            ):
                raise _rate_limited()
        if not self._memory_limiter.consume(
            f"refresh:ip:{client_ip}",
            limit=self._config.refresh_rate_per_ip,
            window=window,
            now=now,
        ) or not self._store.consume_rate_limit(
            bucket=f"refresh:ip:{client_ip}",
            limit=self._config.refresh_rate_per_ip,
            window=window,
            now=now,
        ):
            if reserved:
                self._memory_limiter.release(
                    global_bucket, window=window, now=now
                )
            raise _rate_limited()
        if not refresh_token.startswith("alcyone_rt_"):
            self._store.consume_rate_limit(
                bucket=global_bucket,
                limit=self._config.refresh_rate_global,
                window=window,
                now=now,
            )
            raise _unauthorized()
        outcome: TokenPair | ApkApiError = _unauthorized()
        with self._store.transaction() as conn:
            row = conn.execute(
                "SELECT r.*, f.device_id, f.absolute_expires_at, "
                "f.idle_expires_at, f.revoked_at AS family_revoked_at, "
                "d.status AS device_status, d.scopes_json "
                "FROM refresh_tokens r "
                "JOIN session_families f ON f.family_id = r.family_id "
                "JOIN devices d ON d.device_id = f.device_id "
                "WHERE r.token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is not None:
                family_id = str(row["family_id"])
                device_id = str(row["device_id"])
                if row["used_at"] is not None:
                    grace_pair = self._grace_pair(
                        row, refresh_token, now
                    )
                    if grace_pair is not None:
                        # Legitimate retry within the short grace
                        # window: identical successor pair, family
                        # stays alive.
                        outcome = grace_pair
                    else:
                        # Reuse outside grace: treat as theft and
                        # revoke the entire family, including
                        # current tokens.  Committed before
                        # failing below.
                        self._revoke_family_conn(
                            conn,
                            family_id,
                            now,
                            reason="refresh_reuse",
                        )
                        self._store.append_audit_conn(
                            conn,
                            event_type="refresh_reuse_detected",
                            actor_id=pair_device_actor(device_id),
                            device_id=device_id,
                            details={"family_revoked": True},
                        )
                elif (
                    row["revoked_at"] is None
                    and row["family_revoked_at"] is None
                    and str(row["device_status"]) == "authorized"
                    and _parse_iso(str(row["expires_at"])) > now
                    and _parse_iso(str(row["idle_expires_at"])) > now
                    and _parse_iso(str(row["absolute_expires_at"])) > now
                ):
                    scopes = tuple(
                        ApkScope(value)
                        for value in json.loads(str(row["scopes_json"]))
                    )
                    generation = int(row["generation"]) + 1
                    absolute_expires = _parse_iso(
                        str(row["absolute_expires_at"])
                    )
                    idle_expires = min(
                        now + self._config.refresh_idle_ttl,
                        absolute_expires,
                    )
                    conn.execute(
                        "UPDATE refresh_tokens SET used_at = ? "
                        "WHERE token_hash = ?",
                        (_iso(now), token_hash),
                    )
                    # The successor is now the live token; any
                    # grace ciphertext for earlier generations is
                    # dead.
                    conn.execute(
                        "UPDATE refresh_tokens SET "
                        "grace_ciphertext = NULL, "
                        "grace_expires_at = NULL "
                        "WHERE family_id = ? AND token_hash != ?",
                        (family_id, token_hash),
                    )
                    conn.execute(
                        "UPDATE session_families SET generation = ?, "
                        "idle_expires_at = ?, last_refresh_at = ? "
                        "WHERE family_id = ?",
                        (
                            generation,
                            _iso(idle_expires),
                            _iso(now),
                            family_id,
                        ),
                    )
                    conn.execute(
                        "UPDATE devices SET last_seen_at = ? "
                        "WHERE device_id = ?",
                        (_iso(now), device_id),
                    )
                    outcome = self._issue_tokens(
                        conn,
                        device_id=device_id,
                        family_id=family_id,
                        scopes=scopes,
                        generation=generation,
                        refresh_expires_at=idle_expires,
                        now=now,
                    )
                    grace_payload = json.dumps(
                        {
                            "device_id": outcome.device_id,
                            "family_id": outcome.family_id,
                            "scopes": [
                                scope.value
                                for scope in outcome.scopes
                            ],
                            "access_token": outcome.access_token,
                            "refresh_token": outcome.refresh_token,
                            "access_expires_at": _iso(
                                outcome.access_expires_at
                            ),
                            "refresh_expires_at": _iso(
                                outcome.refresh_expires_at
                            ),
                        },
                        separators=(",", ":"),
                        sort_keys=True,
                    ).encode()
                    conn.execute(
                        "UPDATE refresh_tokens SET "
                        "grace_ciphertext = ?, grace_expires_at = ? "
                        "WHERE token_hash = ?",
                        (
                            _grace_encrypt(
                                refresh_token, grace_payload
                            ),
                            _iso(now + self._config.refresh_grace),
                            token_hash,
                        ),
                    )
                    self._store.append_audit_conn(
                        conn,
                        event_type="token_refreshed",
                        actor_id=pair_device_actor(device_id),
                        device_id=device_id,
                        details={"generation": generation},
                    )
        if isinstance(outcome, ApkApiError):
            self._store.consume_rate_limit(
                bucket=global_bucket,
                limit=self._config.refresh_rate_global,
                window=window,
                now=now,
            )
            raise outcome
        if reserved:
            self._memory_limiter.release(
                global_bucket, window=window, now=now
            )
        return outcome

    def _refresh_token_is_known(
        self, token_hash: str, now: datetime
    ) -> bool:
        """Read-only check for the global-failure bypass."""

        with self._store.read() as conn:
            row = conn.execute(
                "SELECT r.used_at, r.revoked_at, r.expires_at, "
                "f.idle_expires_at, f.absolute_expires_at, "
                "f.revoked_at AS family_revoked_at, "
                "d.status AS device_status FROM refresh_tokens r "
                "JOIN session_families f ON f.family_id = r.family_id "
                "JOIN devices d ON d.device_id = f.device_id "
                "WHERE r.token_hash = ?",
                (token_hash,),
            ).fetchone()
        if row is None:
            return False
        if row["family_revoked_at"] is not None:
            return False
        if str(row["device_status"]) != "authorized":
            return False
        if _parse_iso(str(row["absolute_expires_at"])) <= now:
            return False
        if row["used_at"] is not None:
            return True  # grace retry or reuse handling
        return bool(
            row["revoked_at"] is None
            and _parse_iso(str(row["expires_at"])) > now
            and _parse_iso(str(row["idle_expires_at"])) > now
        )

    def _grace_pair(
        self,
        row: sqlite3.Row,
        refresh_token: str,
        now: datetime,
    ) -> TokenPair | None:
        """Return the identical successor pair for an in-grace retry."""

        if row["family_revoked_at"] is not None:
            return None
        if str(row["device_status"]) != "authorized":
            return None
        ciphertext = row["grace_ciphertext"]
        grace_expires = row["grace_expires_at"]
        if not ciphertext or not grace_expires:
            return None
        if _parse_iso(str(grace_expires)) <= now:
            return None
        if _parse_iso(str(row["absolute_expires_at"])) <= now:
            return None
        plaintext = _grace_decrypt(refresh_token, str(ciphertext))
        if plaintext is None:
            return None
        try:
            data = json.loads(plaintext.decode())
            return TokenPair(
                device_id=str(data["device_id"]),
                family_id=str(data["family_id"]),
                scopes=tuple(
                    ApkScope(value) for value in data["scopes"]
                ),
                access_token=str(data["access_token"]),
                refresh_token=str(data["refresh_token"]),
                access_expires_at=_parse_iso(
                    str(data["access_expires_at"])
                ),
                refresh_expires_at=_parse_iso(
                    str(data["refresh_expires_at"])
                ),
            )
        except (ValueError, KeyError, TypeError):
            return None

    # -- logout / revoke -----------------------------------------------------

    def logout(self, principal: AuthenticatedPrincipal) -> None:
        now = self._clock()
        with self._store.transaction() as conn:
            self._revoke_family_conn(
                conn, principal.family_id, now, reason="logout"
            )
            self._store.append_audit_conn(
                conn,
                event_type="device_logout",
                actor_id=principal.principal_id,
                device_id=principal.device_id,
                details={"family_revoked": True},
            )

    def revoke_device(
        self,
        device_id: str,
        *,
        actor_id: str = "local-admin",
    ) -> bool:
        now = self._clock()
        with self._store.transaction() as conn:
            row = conn.execute(
                "SELECT status FROM devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            if row is None:
                return False
            conn.execute(
                "UPDATE devices SET status = 'revoked', revoked_at = ? "
                "WHERE device_id = ?",
                (_iso(now), device_id),
            )
            families = conn.execute(
                "SELECT family_id FROM session_families "
                "WHERE device_id = ? AND revoked_at IS NULL",
                (device_id,),
            ).fetchall()
            for family in families:
                self._revoke_family_conn(
                    conn,
                    str(family["family_id"]),
                    now,
                    reason="device_revoked",
                )
            self._store.append_audit_conn(
                conn,
                event_type="device_revoked",
                actor_id=actor_id,
                device_id=device_id,
                details={"families_revoked": len(families)},
            )
            return True

    def revoke_all_for_certificate_rotation(self) -> dict[str, int]:
        """Revoke every device/session/pairing in one transaction.

        Certificate rotation changes the pinned fingerprint, so all
        previously paired devices must pair again; their tokens and
        any live pairing code die immediately, with an audit event.
        """

        now = self._clock()
        with self._store.transaction() as conn:
            devices = conn.execute(
                "UPDATE devices SET status = 'revoked', "
                "revoked_at = ? WHERE status = 'authorized'",
                (_iso(now),),
            ).rowcount
            families = conn.execute(
                "SELECT family_id FROM session_families "
                "WHERE revoked_at IS NULL"
            ).fetchall()
            for family in families:
                self._revoke_family_conn(
                    conn,
                    str(family["family_id"]),
                    now,
                    reason="certificate_rotated",
                )
            pairing = conn.execute(
                "UPDATE pairing_codes SET revoked_at = ? "
                "WHERE used_at IS NULL AND revoked_at IS NULL",
                (_iso(now),),
            ).rowcount
            conn.execute(
                "UPDATE refresh_tokens SET grace_ciphertext = NULL, "
                "grace_expires_at = NULL"
            )
            # Clear the fingerprint marker in the same transaction:
            # a pairing code created concurrently either is revoked
            # here or fails its marker check / redeem check.
            conn.execute(
                "UPDATE server_identity SET "
                "certificate_fingerprint_sha256 = NULL WHERE id = 1"
            )
            self._store.append_audit_conn(
                conn,
                event_type="certificate_rotated",
                actor_id="local-admin",
                details={
                    "devices_revoked": devices,
                    "families_revoked": len(families),
                    "pairing_revoked": pairing,
                },
            )
        return {
            "devices_revoked": devices,
            "families_revoked": len(families),
            "pairing_codes_revoked": pairing,
        }

    def _revoke_family_conn(
        self,
        conn: sqlite3.Connection,
        family_id: str,
        now: datetime,
        *,
        reason: str,
    ) -> None:
        conn.execute(
            "UPDATE session_families SET revoked_at = ?, "
            "revoke_reason = ? WHERE family_id = ? "
            "AND revoked_at IS NULL",
            (_iso(now), reason, family_id),
        )
        conn.execute(
            "UPDATE access_tokens SET revoked_at = ? "
            "WHERE family_id = ? AND revoked_at IS NULL",
            (_iso(now), family_id),
        )
        conn.execute(
            "UPDATE refresh_tokens SET revoked_at = ? "
            "WHERE family_id = ? AND revoked_at IS NULL "
            "AND used_at IS NULL",
            (_iso(now), family_id),
        )

    def list_devices(self) -> tuple[DeviceRecord, ...]:
        return self._store.list_devices()

    # -- approval nonces -----------------------------------------------------

    def issue_approval_nonce(
        self,
        *,
        principal: AuthenticatedPrincipal,
        approval_request_id: str,
        fingerprint: str,
    ) -> tuple[str, datetime]:
        """Issue a single-use nonce bound to device+request+fingerprint."""

        issued = self.issue_approval_nonces(
            principal=principal,
            requests=((approval_request_id, fingerprint),),
        )
        return issued[0]

    def issue_approval_nonces(
        self,
        *,
        principal: AuthenticatedPrincipal,
        requests: Sequence[tuple[str, str]],
    ) -> list[tuple[str, datetime]]:
        """Issue many nonces in one transaction.

        Listing N pending approvals must not cost N write
        transactions/fsyncs.  Issuing new nonces does NOT
        invalidate previous unused nonces for the same device and
        approval request: a second list call must not break a
        decision already in flight.  Each nonce is single-use and
        expires quickly; expired rows are pruned once per batch.
        """

        if not requests:
            return []
        now = self._clock()
        expires_at = now + self._config.approval_nonce_ttl
        issued = [
            (secrets.token_urlsafe(16), expires_at)  # 128 bits each
            for _ in requests
        ]
        with self._store.transaction() as conn:
            conn.execute(
                "DELETE FROM approval_nonces WHERE expires_at <= ?",
                (_iso(now),),
            )
            conn.executemany(
                "INSERT INTO approval_nonces (nonce_hash, device_id, "
                "approval_request_id, fingerprint, created_at, "
                "expires_at) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        hash_secret("approval-nonce", nonce),
                        principal.device_id,
                        approval_request_id,
                        fingerprint,
                        _iso(now),
                        _iso(expires_at),
                    )
                    for (nonce, _expiry), (
                        approval_request_id,
                        fingerprint,
                    ) in zip(issued, requests, strict=True)
                ],
            )
        return issued

    def consume_approval_nonce(
        self,
        *,
        principal: AuthenticatedPrincipal,
        approval_request_id: str,
        fingerprint: str,
        nonce: str,
    ) -> bool:
        now = self._clock()
        nonce_hash = hash_secret("approval-nonce", nonce)
        with self._store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM approval_nonces WHERE nonce_hash = ?",
                (nonce_hash,),
            ).fetchone()
            if row is None or row["used_at"] is not None:
                return False
            if str(row["device_id"]) != principal.device_id:
                return False
            if str(row["approval_request_id"]) != approval_request_id:
                return False
            if not compare_digest(
                str(row["fingerprint"]), fingerprint
            ):
                return False
            if _parse_iso(str(row["expires_at"])) <= now:
                return False
            cursor = conn.execute(
                "UPDATE approval_nonces SET used_at = ? "
                "WHERE nonce_hash = ? AND used_at IS NULL",
                (_iso(now), nonce_hash),
            )
            return cursor.rowcount == 1


def pair_device_actor(device_id: str) -> str:
    return f"apk-device:{device_id}"


def _unauthorized() -> ApkApiError:
    return ApkApiError(
        status=401,
        code=ApkErrorCode.UNAUTHORIZED,
        message="Authentication failed.",
    )


# Referenced for protocol validation by callers.
SUPPORTED_PROTOCOL_VERSIONS = (PROTOCOL_VERSION,)
