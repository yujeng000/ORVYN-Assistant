"""Subfase 2A pairing/device/token lifecycle tests."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from home_server.apk_auth import ApkAuthService, AuthConfig
from home_server.apk_contracts import ApkApiError, ApkScope, TokenPair
from home_server.apk_store import ApkStore

NOW = datetime(2026, 12, 26, 2, 0, tzinfo=UTC)
IP = "192.168.1.50"


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


def _auth(
    tmp_path: Path,
    clock: Clock,
    config: AuthConfig | None = None,
) -> tuple[ApkStore, ApkAuthService]:
    store = ApkStore(tmp_path / "server.db", clock=clock)
    store.initialize()
    return store, ApkAuthService(store, config=config, clock=clock)


def _pair(auth: ApkAuthService) -> TokenPair:
    code, _ = auth.create_pairing_code()
    return auth.redeem_pairing(
        pairing_code=code,
        device_name="HP Akbar",
        app_version="1.0.0",
        protocol_version="1.0",
        client_ip=IP,
    )


def test_pairing_code_single_use_and_token_shape(tmp_path: Path) -> None:
    clock = Clock()
    store, auth = _auth(tmp_path, clock)
    try:
        code, expires = auth.create_pairing_code()
        # 128-bit code displayed grouped; max 5 minute lifetime.
        assert len(code.replace("-", "")) == 32
        assert expires - clock.now <= timedelta(minutes=5)
        pair = auth.redeem_pairing(
            pairing_code=code.lower(),
            device_name="HP Akbar",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip=IP,
        )
        assert pair.access_token.startswith("alcyone_at_")
        assert pair.refresh_token.startswith("alcyone_rt_")
        assert timedelta(minutes=5) <= (
            pair.access_expires_at - clock.now
        ) <= timedelta(minutes=15)
        assert ApkScope.CHAT in pair.scopes

        with pytest.raises(ApkApiError) as raised:
            auth.redeem_pairing(
                pairing_code=code,
                device_name="HP Lain",
                app_version="1.0.0",
                protocol_version="1.0",
                client_ip=IP,
            )
        assert raised.value.status == 401

        principal = auth.authenticate(pair.access_token)
        assert principal is not None
        assert principal.device_id == pair.device_id
        assert auth.authenticate("alcyone_at_wrong") is None
        assert auth.authenticate(pair.refresh_token) is None
    finally:
        store.close()


def test_pairing_expiry_attempt_lock_and_rate_limit(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store, auth = _auth(
        tmp_path,
        clock,
        AuthConfig(pairing_rate_per_ip=20),
    )
    try:
        code, _ = auth.create_pairing_code()
        for _ in range(3):
            with pytest.raises(ApkApiError):
                auth.redeem_pairing(
                    pairing_code="0000-0000-0000-0000-"
                    "0000-0000-0000-0000",
                    device_name="Penyerang",
                    app_version="1.0.0",
                    protocol_version="1.0",
                    client_ip=IP,
                )
        # Wrong guesses never lock out the legitimate code (H2):
        # the correct code still redeems afterwards.
        pair = auth.redeem_pairing(
            pairing_code=code,
            device_name="HP Akbar",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip=IP,
        )
        assert pair.device_id

        code2, _ = auth.create_pairing_code()
        clock.now += timedelta(minutes=6)
        with pytest.raises(ApkApiError):
            auth.redeem_pairing(
                pairing_code=code2,
                device_name="HP Akbar",
                app_version="1.0.0",
                protocol_version="1.0",
                client_ip=IP,
            )
    finally:
        store.close()

    clock2 = Clock()
    store2, auth2 = _auth(
        tmp_path / "second",
        clock2,
        AuthConfig(pairing_rate_per_ip=2, pairing_rate_global=100),
    )
    try:
        auth2.create_pairing_code()
        for _ in range(2):
            with pytest.raises(ApkApiError) as raised:
                auth2.redeem_pairing(
                    pairing_code="1111-1111-1111-1111-"
                    "1111-1111-1111-1111",
                    device_name="Penyerang",
                    app_version="1.0.0",
                    protocol_version="1.0",
                    client_ip=IP,
                )
            assert raised.value.status == 401
        with pytest.raises(ApkApiError) as raised:
            auth2.redeem_pairing(
                pairing_code="1111-1111-1111-1111-"
                "1111-1111-1111-1111",
                device_name="Penyerang",
                app_version="1.0.0",
                protocol_version="1.0",
                client_ip=IP,
            )
        assert raised.value.status == 429
    finally:
        store2.close()


def test_new_pairing_code_revokes_previous(tmp_path: Path) -> None:
    clock = Clock()
    store, auth = _auth(tmp_path, clock)
    try:
        first, _ = auth.create_pairing_code()
        second, _ = auth.create_pairing_code()
        with pytest.raises(ApkApiError):
            auth.redeem_pairing(
                pairing_code=first,
                device_name="HP",
                app_version="1.0.0",
                protocol_version="1.0",
                client_ip=IP,
            )
        pair = auth.redeem_pairing(
            pairing_code=second,
            device_name="HP",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip=IP,
        )
        assert pair.device_id
    finally:
        store.close()


def test_access_expiry_refresh_rotation_and_reuse_revokes_family(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store, auth = _auth(tmp_path, clock)
    try:
        pair = _pair(auth)
        clock.now += timedelta(minutes=11)
        assert auth.authenticate(pair.access_token) is None

        rotated = auth.refresh(
            refresh_token=pair.refresh_token, client_ip=IP
        )
        assert rotated.refresh_token != pair.refresh_token
        assert auth.authenticate(rotated.access_token) is not None

        # Immediate retry within grace returns the identical pair.
        retry = auth.refresh(
            refresh_token=pair.refresh_token, client_ip=IP
        )
        assert retry.access_token == rotated.access_token
        assert retry.refresh_token == rotated.refresh_token
        assert auth.authenticate(rotated.access_token) is not None

        # Reuse after the grace window revokes the family.
        clock.now += timedelta(seconds=16)
        with pytest.raises(ApkApiError):
            auth.refresh(refresh_token=pair.refresh_token, client_ip=IP)
        assert auth.authenticate(rotated.access_token) is None
        with pytest.raises(ApkApiError):
            auth.refresh(
                refresh_token=rotated.refresh_token, client_ip=IP
            )
        events = [e.event_type for e in store.audit_events(limit=50)]
        assert "refresh_reuse_detected" in events
    finally:
        store.close()


def test_logout_and_device_revoke(tmp_path: Path) -> None:
    clock = Clock()
    store, auth = _auth(tmp_path, clock)
    try:
        pair = _pair(auth)
        principal = auth.authenticate(pair.access_token)
        assert principal is not None
        auth.logout(principal)
        assert auth.authenticate(pair.access_token) is None
        with pytest.raises(ApkApiError):
            auth.refresh(refresh_token=pair.refresh_token, client_ip=IP)

        pair2 = _pair(auth)
        assert auth.revoke_device(pair2.device_id) is True
        assert auth.authenticate(pair2.access_token) is None
        with pytest.raises(ApkApiError):
            auth.refresh(
                refresh_token=pair2.refresh_token, client_ip=IP
            )
        devices = auth.list_devices()
        assert any(
            device.device_id == pair2.device_id
            and device.status.value == "revoked"
            for device in devices
        )
        assert auth.revoke_device("device-unknown") is False
    finally:
        store.close()


def test_session_survives_restart(tmp_path: Path) -> None:
    clock = Clock()
    store, auth = _auth(tmp_path, clock)
    pair = _pair(auth)
    store.close()

    store2, auth2 = _auth(tmp_path, clock)
    try:
        principal = auth2.authenticate(pair.access_token)
        assert principal is not None
        rotated = auth2.refresh(
            refresh_token=pair.refresh_token, client_ip=IP
        )
        assert auth2.authenticate(rotated.access_token) is not None
    finally:
        store2.close()


def test_approval_nonce_bound_and_single_use(tmp_path: Path) -> None:
    clock = Clock()
    store, auth = _auth(tmp_path, clock)
    try:
        pair = _pair(auth)
        principal = auth.authenticate(pair.access_token)
        assert principal is not None
        fingerprint = "a" * 64
        nonce, _ = auth.issue_approval_nonce(
            principal=principal,
            approval_request_id="approval-1",
            fingerprint=fingerprint,
        )
        assert not auth.consume_approval_nonce(
            principal=principal,
            approval_request_id="approval-1",
            fingerprint="b" * 64,
            nonce=nonce,
        )
        assert auth.consume_approval_nonce(
            principal=principal,
            approval_request_id="approval-1",
            fingerprint=fingerprint,
            nonce=nonce,
        )
        assert not auth.consume_approval_nonce(
            principal=principal,
            approval_request_id="approval-1",
            fingerprint=fingerprint,
            nonce=nonce,
        )

        nonce2, _ = auth.issue_approval_nonce(
            principal=principal,
            approval_request_id="approval-2",
            fingerprint=fingerprint,
        )
        clock.now += timedelta(minutes=3)
        assert not auth.consume_approval_nonce(
            principal=principal,
            approval_request_id="approval-2",
            fingerprint=fingerprint,
            nonce=nonce2,
        )
    finally:
        store.close()


def test_auth_config_bounds() -> None:
    with pytest.raises(ValueError):
        AuthConfig(access_ttl=timedelta(minutes=30))
    with pytest.raises(ValueError):
        AuthConfig(pairing_ttl=timedelta(minutes=10))


# -- Security-review regressions --


def test_h2_wrong_guesses_from_many_ips_do_not_kill_code(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store = ApkStore(tmp_path / "server.db", clock=clock)
    store.initialize()
    auth = ApkAuthService(
        store,
        config=AuthConfig(pairing_rate_global=100),
        clock=clock,
    )
    try:
        code, _ = auth.create_pairing_code()
        for index in range(20):
            with pytest.raises(ApkApiError):
                auth.redeem_pairing(
                    pairing_code="0000-0000-0000-0000-"
                    "0000-0000-0000-0000",
                    device_name="Penyerang",
                    app_version="1.0.0",
                    protocol_version="1.0",
                    client_ip=f"192.168.1.{100 + index}",
                )
        pair = auth.redeem_pairing(
            pairing_code=code,
            device_name="HP Akbar",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip=IP,
        )
        assert pair.device_id
        # Failure audit is sampled, not one fsync per attempt.
        failures = [
            event
            for event in store.audit_events(limit=200)
            if event.event_type == "pairing_failed"
        ]
        assert len(failures) <= 25
    finally:
        store.close()


def test_m4_grace_ciphertext_not_plaintext(tmp_path: Path) -> None:
    clock = Clock()
    store = ApkStore(tmp_path / "server.db", clock=clock)
    store.initialize()
    auth = ApkAuthService(store, clock=clock)
    try:
        code, _ = auth.create_pairing_code()
        pair = auth.redeem_pairing(
            pairing_code=code,
            device_name="HP",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip=IP,
        )
        rotated = auth.refresh(
            refresh_token=pair.refresh_token, client_ip=IP
        )
        raw = store.path.read_bytes()
        wal = Path(f"{store.path}-wal")
        if wal.exists():
            raw += wal.read_bytes()
        assert rotated.access_token.encode() not in raw
        assert rotated.refresh_token.encode() not in raw
        retry = auth.refresh(
            refresh_token=pair.refresh_token, client_ip=IP
        )
        assert retry.refresh_token == rotated.refresh_token
    finally:
        store.close()


# -- Medium re-review regressions --


def test_pairing_global_failure_bucket_default_config(
    tmp_path: Path,
) -> None:
    """30 wrong guesses (default global limit) must not block the
    legitimate 128-bit code; further wrong guesses are bounded."""

    clock = Clock()
    store, auth = _auth(tmp_path, clock)  # default AuthConfig
    try:
        code, _ = auth.create_pairing_code()
        for index in range(30):
            with pytest.raises(ApkApiError) as raised:
                auth.redeem_pairing(
                    pairing_code="0000-0000-0000-0000-"
                    "0000-0000-0000-0000",
                    device_name="Penyerang",
                    app_version="1.0.0",
                    protocol_version="1.0",
                    client_ip=f"192.168.2.{index + 1}",
                )
            assert raised.value.status == 401
        # Global failure bucket is now full, yet the valid code
        # still redeems from a fresh address.
        pair = auth.redeem_pairing(
            pairing_code=code,
            device_name="HP Akbar",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip=IP,
        )
        assert pair.device_id
        # Wrong guesses stay bounded (429, no DB write path) and a
        # newly issued valid code still redeems.
        code2, _ = auth.create_pairing_code()
        with pytest.raises(ApkApiError) as raised:
            auth.redeem_pairing(
                pairing_code="1111-1111-1111-1111-"
                "1111-1111-1111-1111",
                device_name="Penyerang",
                app_version="1.0.0",
                protocol_version="1.0",
                client_ip="192.168.2.200",
            )
        assert raised.value.status == 429
        pair2 = auth.redeem_pairing(
            pairing_code=code2,
            device_name="HP Akbar",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip=IP,
        )
        assert pair2.device_id
    finally:
        store.close()


def test_rate_limiter_dict_bounded_many_ips(tmp_path: Path) -> None:
    clock = Clock()
    store, auth = _auth(
        tmp_path,
        clock,
        AuthConfig(pairing_rate_global=5, refresh_rate_global=5),
    )
    try:
        auth.create_pairing_code()
        for index in range(100):
            with pytest.raises(ApkApiError):
                auth.redeem_pairing(
                    pairing_code="0000-0000-0000-0000-"
                    "0000-0000-0000-0000",
                    device_name="Penyerang",
                    app_version="1.0.0",
                    protocol_version="1.0",
                    client_ip=f"10.0.{index}.1",
                )
        # Per-IP entries exist only for attempts that passed the
        # global bucket (5), plus the global bucket itself.
        assert len(auth._memory_limiter._buckets) <= 6

        for index in range(100):
            with pytest.raises(ApkApiError):
                auth.refresh(
                    refresh_token="alcyone_rt_wrong-token-value",
                    client_ip=f"10.1.{index}.1",
                )
        assert len(auth._memory_limiter._buckets) <= 12
        assert (
            len(auth._memory_limiter._buckets)
            <= auth._memory_limiter._max_entries
        )
    finally:
        store.close()


def test_pairing_code_bound_to_certificate_fingerprint(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store, auth = _auth(tmp_path, clock)
    old_fingerprint = "a" * 64
    new_fingerprint = "b" * 64
    try:
        store.set_certificate_fingerprint(old_fingerprint)
        code, _ = auth.create_pairing_code(
            certificate_fingerprint=old_fingerprint
        )
        # Rotation clears the marker and revokes the code.
        auth.revoke_all_for_certificate_rotation()
        assert store.certificate_fingerprint() is None
        with pytest.raises(ApkApiError):
            auth.redeem_pairing(
                pairing_code=code,
                device_name="HP",
                app_version="1.0.0",
                protocol_version="1.0",
                client_ip=IP,
            )
        # A pair racing rotation cannot create an old-fingerprint
        # code after the marker moved.
        with pytest.raises(ValueError):
            auth.create_pairing_code(
                certificate_fingerprint=old_fingerprint
            )
        store.set_certificate_fingerprint(new_fingerprint)
        with pytest.raises(ValueError):
            auth.create_pairing_code(
                certificate_fingerprint=old_fingerprint
            )
        code2, _ = auth.create_pairing_code(
            certificate_fingerprint=new_fingerprint
        )
        # Marker moving again (manual cert swap) kills redeem.
        store.set_certificate_fingerprint(old_fingerprint)
        with pytest.raises(ApkApiError):
            auth.redeem_pairing(
                pairing_code=code2,
                device_name="HP",
                app_version="1.0.0",
                protocol_version="1.0",
                client_ip=IP,
            )
        store.set_certificate_fingerprint(new_fingerprint)
        pair = auth.redeem_pairing(
            pairing_code=code2,
            device_name="HP",
            app_version="1.0.0",
            protocol_version="1.0",
            client_ip=IP,
        )
        assert pair.device_id
    finally:
        store.close()


def test_pairing_device_name_app_version_sanitized(
    tmp_path: Path,
) -> None:
    clock = Clock()
    store, auth = _auth(tmp_path, clock)
    try:
        code, _ = auth.create_pairing_code()
        pair = auth.redeem_pairing(
            pairing_code=code,
            device_name="HP\n\u202etoken=supersecretvalue",
            app_version="token=supersecretvalue",
            protocol_version="1.0",
            client_ip=IP,
        )
        device = store.get_device(pair.device_id)
        assert device is not None
        assert "\n" not in device.name
        assert "\u202e" not in device.name
        assert device.app_version == "unknown"
        paired = [
            event
            for event in store.audit_events(limit=50)
            if event.event_type == "device_paired"
        ]
        assert paired
        assert "supersecretvalue" not in str(paired[-1].details)
    finally:
        store.close()
