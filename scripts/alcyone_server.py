#!/usr/bin/env python3
"""Local admin CLI for the ALCYONE APK backend server.

Commands: setup, pair, run, status, revoke-device, backup-check,
approval-request.  This CLI runs only on the owner's host.  Secrets
are never accepted as command-line arguments; the single-use pairing
code is printed only by the local ``pair`` command for QR/manual
entry and is never logged or audited.

Light admin commands (status, backup-check, revoke-device) open the
existing database directly: they never create a database, never load
a chat provider, and never prune.  ``setup --rotate-cert`` reaches
certificate rotation even when the current certificate is expired or
mismatched, revokes every device/session/pairing code, and requires
the server to be stopped.  Bind/port/provider overrides are only
accepted by setup/run (and are saved); other commands refuse
overrides that deviate from the stored settings.

Note: this CLI ships with the source checkout only; the wheel does
not install an ``alcyone-server`` entry point (known residual).
"""

import argparse
import json
import logging
import os
import signal
import sqlite3
import sys
import threading
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from home_server.apk_auth import ApkAuthService  # noqa: E402
from home_server.apk_contracts import (  # noqa: E402
    SCOPE_PRESETS,
    PairingOffer,
)
from home_server.apk_store import (  # noqa: E402
    ApkStore,
    ApkStoreError,
    check_database_file,
)
from home_server.certificates import (  # noqa: E402
    CertificateError,
    certificate_covers_bind,
    certificate_paths,
    ensure_certificate,
    load_certificate,
    validate_certificate_covers_bind,
)
from home_server.http_server import (  # noqa: E402
    is_cgnat_host,
    validate_bind_host,
)
from home_server.runtime import (  # noqa: E402
    ServerInstanceLock,
    ServerSettings,
    build_runtime,
    settings_file_ok,
)

DB_NAME = "alcyone-server.db"


def _default_data_dir() -> Path:
    configured = os.environ.get("ALCYONE_DATA_DIR", "").strip()
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".local" / "share" / "alcyone" / "server"


def _server_url(settings: ServerSettings) -> str:
    host = settings.bind_host
    if ":" in host:
        host = f"[{host}]"
    return f"https://{host}:{settings.port}"


def _warn_bind(settings: ServerSettings) -> None:
    if settings.bind_host == "127.0.0.1":
        print()
        print(
            "Note: bind is loopback only, so a phone cannot "
            "reach it. Re-run setup with --bind <LAN/VPN IP> "
            "for pairing a phone."
        )
    elif is_cgnat_host(settings.bind_host):
        print()
        print(
            "Warning: bind is in 100.64.0.0/10 (CGNAT). That is "
            "common for VPN overlays (e.g. Tailscale) but can also "
            "be an ISP CGNAT address reachable by other customers. "
            "Only use it on a network you trust."
        )


def _stored_settings(data_dir: Path) -> ServerSettings:
    return ServerSettings.load(data_dir)


def _reject_deviating_overrides(
    args: argparse.Namespace,
    stored: ServerSettings,
) -> None:
    bind = getattr(args, "bind", None)
    if bind is not None:
        # On ValueError keep the raw value; the mismatch below
        # reports the coherence error.
        with suppress(ValueError):
            bind = validate_bind_host(bind)
    port = getattr(args, "port", None)
    provider = getattr(args, "provider", None)
    if (
        (bind is not None and bind != stored.bind_host)
        or (port is not None and port != stored.port)
        or (provider is not None and provider != stored.provider_mode)
    ):
        raise ValueError(
            "bind/port/provider overrides deviate from the stored "
            "settings; change them with setup (or run, which saves "
            "them) so pairing offers always match the server."
        )


def _open_store(data_dir: Path) -> ApkStore:
    """Open the existing database; never create one."""

    store = ApkStore(data_dir / DB_NAME, create=False)
    store.initialize()
    return store


def cmd_setup(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    stored = _stored_settings(data_dir)
    settings = ServerSettings(
        bind_host=args.bind or stored.bind_host,
        port=args.port or stored.port,
        provider_mode=args.provider or stored.provider_mode,
    )
    validate_bind_host(settings.bind_host)
    # Setup (especially rotation) must not race a running server.
    with ServerInstanceLock(data_dir):
        store = ApkStore(data_dir / DB_NAME)
        try:
            server_id = store.initialize()
            auth = ApkAuthService(store)
            revoked: dict[str, int] | None = None
            if args.rotate_cert:
                # Revoke first, then replace the certificate
                # without loading the old one: expired, mismatched,
                # corrupt, or permissive-key certificates all
                # recover here.  Symlinks are still refused.
                revoked = auth.revoke_all_for_certificate_rotation()
            # Validate/create the certificate for the requested
            # bind BEFORE saving settings: a SAN mismatch must
            # leave the stored settings coherent with the
            # existing certificate.
            certificate = ensure_certificate(
                data_dir,
                bind_host=settings.bind_host,
                server_id=server_id,
                rotate=bool(args.rotate_cert),
            )
            validate_certificate_covers_bind(
                certificate, settings.bind_host
            )
            store.set_certificate_fingerprint(
                certificate.fingerprint_sha256
            )
            settings.save(data_dir)
        finally:
            store.close()
    print("ALCYONE server setup complete.")
    print(f"Server ID   : {server_id}")
    print(f"Data dir    : {data_dir}")
    print(f"Bind        : {_server_url(settings)}")
    print(f"Cert SHA-256: {certificate.fingerprint_sha256}")
    print(f"Provider    : {settings.provider_mode} (checked at run)")
    if revoked is not None:
        print(
            "Certificate rotated: "
            f"{revoked['devices_revoked']} device(s), "
            f"{revoked['families_revoked']} session(s), "
            f"{revoked['pairing_codes_revoked']} pairing code(s) "
            "revoked. Pair devices again."
        )
    print()
    print("Next:")
    print("  1. Run: scripts/alcyone-server run")
    print("  2. In another terminal: scripts/alcyone-server pair")
    print("  3. Scan the QR payload with the ALCYONE APK.")
    _warn_bind(settings)
    return 0


def cmd_pair(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    settings = _stored_settings(data_dir)
    _reject_deviating_overrides(args, settings)
    store = _open_store(data_dir)
    try:
        certificate = load_certificate(data_dir)
        if certificate is None:
            raise CertificateError(
                "certificate not created yet; run setup first."
            )
        validate_certificate_covers_bind(
            certificate, settings.bind_host
        )
        auth = ApkAuthService(store)
        scopes = SCOPE_PRESETS[args.scope]
        # Bound to this fingerprint inside the creation
        # transaction: a concurrent rotation makes this fail
        # instead of issuing a surviving old-fingerprint code.
        code, expires_at = auth.create_pairing_code(
            scopes=scopes,
            certificate_fingerprint=(
                certificate.fingerprint_sha256
            ),
        )
        offer = PairingOffer(
            server_id=store.server_id(),
            server_url=_server_url(settings),
            certificate_fingerprint_sha256=(
                certificate.fingerprint_sha256
            ),
            pairing_code=code,
            expires_at=expires_at,
        )
    finally:
        store.close()
    print("Pairing offer (single use, expires in 5 minutes).")
    print(f"Scope preset: {args.scope} "
          f"({', '.join(scope.value for scope in scopes)})")
    print("Do not share or log this code.")
    print()
    print("QR payload:")
    print(offer.qr_payload())
    print()
    print("Manual entry:")
    for key, value in offer.manual_fields().items():
        print(f"  {key}: {value}")
    _warn_bind(settings)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    data_dir = Path(args.data_dir).expanduser()
    stored = _stored_settings(data_dir)
    settings = ServerSettings(
        bind_host=args.bind or stored.bind_host,
        port=args.port or stored.port,
        provider_mode=args.provider or stored.provider_mode,
    )
    validate_bind_host(settings.bind_host)
    with ServerInstanceLock(data_dir):
        if settings != stored:
            existing_certificate = load_certificate(data_dir)
            if existing_certificate is not None:
                # Fail closed before persisting an incoherent
                # bind/cert combination.
                validate_certificate_covers_bind(
                    existing_certificate, settings.bind_host
                )
            settings.save(data_dir)
            print(
                "Saved bind/port/provider overrides to settings "
                "so pairing offers stay coherent."
            )
        runtime = build_runtime(data_dir=data_dir, settings=settings)
        try:
            server = runtime.build_https_server()
            certificate = runtime.certificate
            assert certificate is not None
            print("ALCYONE APK backend server")
            print(f"Server ID   : {runtime.server_id}")
            print(f"Listening   : {server.url} (LAN/VPN only, HTTPS)")
            print(f"Cert SHA-256: {certificate.fingerprint_sha256}")
            print(
                "Chat provider: "
                f"{runtime.provider_status}"
                + (
                    f" ({runtime.provider_id})"
                    if runtime.provider_id
                    else ""
                )
            )
            print("OS/root execution: disabled")
            _warn_bind(settings)
            print("Press Ctrl+C to stop.")

            def _stop(signum: int, frame: object) -> None:
                _ = signum, frame
                threading.Thread(
                    target=server.shutdown, daemon=True
                ).start()

            signal.signal(signal.SIGINT, _stop)
            signal.signal(signal.SIGTERM, _stop)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                server.shutdown()
        finally:
            runtime.close()
    print("Server stopped.")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    settings = _stored_settings(data_dir)
    _reject_deviating_overrides(args, settings)
    store = _open_store(data_dir)
    try:
        chain_ok, audit_count = store.verify_audit_chain()
        print(f"Server ID   : {store.server_id()}")
        print(f"Bind        : {_server_url(settings)}")
        print(f"Provider    : {settings.provider_mode} "
              "(checked at run)")
        try:
            certificate = load_certificate(data_dir)
            cert_text = (
                certificate.fingerprint_sha256
                if certificate
                else "not created yet (run setup)"
            )
        except CertificateError as error:
            cert_text = f"INVALID ({error})"
            chain_ok = False
        print(f"Certificate : {cert_text}")
        print(
            f"Audit chain : {'valid' if chain_ok else 'INVALID'} "
            f"({audit_count} events)"
        )
        pending = store.pending_approval_count(datetime.now(UTC))
        print(f"Pending approvals: {pending}")
        devices = store.list_devices()
        print(f"Devices     : {len(devices)}")
        for device in devices:
            last_seen = (
                device.last_seen_at.isoformat()
                if device.last_seen_at
                else "never"
            )
            print(
                f"  - {device.device_id}  {device.name!r}  "
                f"{device.status.value}  last_seen={last_seen}  "
                f"scopes={','.join(s.value for s in device.scopes)}"
            )
        return 0 if chain_ok else 1
    finally:
        store.close()


def cmd_revoke_device(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    settings = _stored_settings(data_dir)
    _reject_deviating_overrides(args, settings)
    store = _open_store(data_dir)
    try:
        auth = ApkAuthService(store)
        revoked = auth.revoke_device(args.device_id)
        if not revoked:
            print(f"Unknown device: {args.device_id}")
            return 1
        print(f"Device revoked: {args.device_id}")
        print(
            "All its sessions are invalid immediately "
            "(the running server checks the database per request)."
        )
        return 0
    finally:
        store.close()


def cmd_backup_check(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    if args.file:
        result = check_database_file(Path(args.file).expanduser())
        print(json.dumps(result, indent=2, sort_keys=True))
        print(
            "Note: --file checks the database file only; a complete "
            "backup is the whole data directory (database + "
            "certificate + key + server.json), owner-only."
        )
        if result.get("ok"):
            print("Backup check passed.")
            return 0
        print("Backup check FAILED.")
        return 1

    settings = _stored_settings(data_dir)
    _reject_deviating_overrides(args, settings)
    db_path = data_dir / DB_NAME
    if not db_path.is_file() or db_path.is_symlink():
        result = {
            "ok": False,
            "error": "database does not exist; run setup first",
            "path": str(db_path),
        }
        print(json.dumps(result, indent=2, sort_keys=True))
        print("Backup check FAILED.")
        return 1
    store = _open_store(data_dir)
    try:
        result = store.backup_check()
    finally:
        store.close()
    cert_path, key_path = certificate_paths(data_dir)
    result["certificate_present"] = cert_path.is_file()
    result["key_present"] = key_path.is_file()
    result["settings_ok"] = settings_file_ok(data_dir)
    try:
        certificate = load_certificate(data_dir)
        result["certificate_valid"] = certificate is not None
        result["certificate_fingerprint_sha256"] = (
            certificate.fingerprint_sha256 if certificate else None
        )
        result["certificate_covers_bind"] = bool(
            certificate
            and certificate_covers_bind(
                certificate, settings.bind_host
            )
        )
    except CertificateError:
        result["certificate_valid"] = False
        result["certificate_fingerprint_sha256"] = None
        result["certificate_covers_bind"] = False
    result["backup_scope"] = "data_directory"
    result["complete_directory_backup"] = bool(
        result["certificate_present"]
        and result["key_present"]
        and result["settings_ok"]
    )
    result["ok"] = bool(
        result["ok"]
        and result["complete_directory_backup"]
        and result["certificate_valid"]
        and result["certificate_covers_bind"]
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["ok"]:
        print(
            "Backup check passed. Back up the whole data directory "
            "(database + certificate + key + server.json) with "
            "owner-only permissions."
        )
        return 0
    print("Backup check FAILED.")
    return 1


def cmd_approval_request(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    settings = _stored_settings(data_dir)
    _reject_deviating_overrides(args, settings)
    if not (data_dir / DB_NAME).is_file():
        raise ApkStoreError(
            "server database does not exist; run setup first."
        )
    print(
        "Warning: do not put secrets, passwords, or tokens in "
        "--reason/--description. They are stored on the server, "
        "shown on the paired APK, and may remain in shell history "
        "and the process list.",
        file=sys.stderr,
    )
    # Producer composition without a chat provider; the request is
    # persisted and decided from the APK.  Nothing executes on the
    # OS in this subphase.
    runtime = build_runtime(
        data_dir=data_dir,
        settings=ServerSettings(
            bind_host=settings.bind_host,
            port=settings.port,
            provider_mode="none",
        ),
    )
    try:
        created = runtime.create_local_approval_request(
            reason=args.reason,
            action_description=args.description,
            ttl=timedelta(minutes=args.ttl_minutes),
        )
    finally:
        runtime.close()
    print("Local approval request created (pending).")
    print(f"Request ID  : {created['request_id']}")
    print(f"Fingerprint : {created['fingerprint']}")
    print(f"Expires     : {created['expires_at']}")
    print(
        "Decide it from the paired ALCYONE APK. OS execution is "
        "disabled in this subphase; approval never runs anything."
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="alcyone-server",
        description="ALCYONE APK backend local admin CLI.",
    )
    parser.add_argument(
        "--data-dir",
        default=str(_default_data_dir()),
        help="Server data directory (default: %(default)s).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_bind_options(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "--bind",
            default=None,
            help="Specific LAN/VPN/loopback IP to bind.",
        )
        sub.add_argument(
            "--port",
            type=int,
            default=None,
            help="HTTPS port (default from settings, 8443).",
        )

    setup = subparsers.add_parser(
        "setup", help="Create data dir, database, and certificate."
    )
    add_bind_options(setup)
    setup.add_argument(
        "--provider",
        choices=("auto", "none", "groq"),
        default=None,
        help="Chat provider mode stored in settings.",
    )
    setup.add_argument(
        "--rotate-cert",
        action="store_true",
        help=(
            "Rotate certificate, revoking all devices/sessions "
            "(pair again). Recovers expired/mismatched certs."
        ),
    )
    setup.set_defaults(handler=cmd_setup)

    pair = subparsers.add_parser(
        "pair", help="Print a single-use pairing QR payload."
    )
    add_bind_options(pair)
    pair.add_argument(
        "--scope",
        choices=tuple(SCOPE_PRESETS),
        default="full",
        help=(
            "Least-privilege scope preset (default: full). "
            "chat = status+chat, status = read-only, "
            "approval = approvals without chat."
        ),
    )
    pair.set_defaults(handler=cmd_pair)

    run = subparsers.add_parser(
        "run", help="Run the HTTPS server in the foreground."
    )
    add_bind_options(run)
    run.add_argument(
        "--provider",
        choices=("auto", "none", "groq"),
        default=None,
        help="Chat provider mode (saved to settings).",
    )
    run.set_defaults(handler=cmd_run)

    status = subparsers.add_parser(
        "status", help="Show local server/device status."
    )
    add_bind_options(status)
    status.set_defaults(handler=cmd_status)

    revoke = subparsers.add_parser(
        "revoke-device", help="Revoke a paired device immediately."
    )
    add_bind_options(revoke)
    revoke.add_argument("device_id")
    revoke.set_defaults(handler=cmd_revoke_device)

    backup = subparsers.add_parser(
        "backup-check",
        help="Verify database integrity and audit chain.",
    )
    add_bind_options(backup)
    backup.add_argument(
        "--file",
        default=None,
        help="Check a copied backup database file read-only.",
    )
    backup.set_defaults(handler=cmd_backup_check)

    approval = subparsers.add_parser(
        "approval-request",
        help=(
            "Create a local approval request for the APK to "
            "decide (OS execution stays disabled)."
        ),
    )
    approval.add_argument(
        "--reason",
        required=True,
        help="Reason shown on the APK. Never include secrets.",
    )
    approval.add_argument(
        "--description",
        required=True,
        help="Description shown on the APK. Never include secrets.",
    )
    approval.add_argument(
        "--ttl-minutes", type=int, default=10,
        help="Request lifetime, 1-60 minutes (default 10).",
    )
    approval.set_defaults(handler=cmd_approval_request)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        handler = args.handler
        return int(handler(args))
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except (ValueError, RuntimeError) as error:
        # Our own safe messages; never a traceback.
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error) as error:
        print(
            f"Error: operation failed safely "
            f"({type(error).__name__}). Check the data directory "
            "permissions and free space.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
