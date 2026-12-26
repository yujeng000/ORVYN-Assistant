"""Local self-signed TLS certificate for the APK backend.

The certificate is generated on the owner's host with the system
OpenSSL tool (no new Python dependency), stored owner-only in the
server data directory, and pinned by the APK via the SHA-256
fingerprint carried in the pairing QR payload.  Rotating the
certificate changes the fingerprint and therefore requires pairing
again; it is never done silently.
"""

import base64
import hashlib
import ipaddress
import os
import shutil
import ssl
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


class CertificateError(RuntimeError):
    """Raised when the local TLS certificate cannot be trusted."""


@dataclass(frozen=True, slots=True)
class CertificateInfo:
    cert_path: Path
    key_path: Path
    fingerprint_sha256: str
    subject_alt_names: tuple[str, ...]

    @property
    def fingerprint_colon(self) -> str:
        raw = self.fingerprint_sha256
        return ":".join(
            raw[index : index + 2].upper()
            for index in range(0, len(raw), 2)
        )


def certificate_paths(data_dir: Path) -> tuple[Path, Path]:
    return data_dir / "server-cert.pem", data_dir / "server-key.pem"


def fingerprint_of_pem(pem_text: str) -> str:
    """SHA-256 fingerprint of the DER encoding of a PEM certificate."""

    body_lines = []
    inside = False
    for line in pem_text.splitlines():
        stripped = line.strip()
        if stripped == "-----BEGIN CERTIFICATE-----":
            inside = True
            continue
        if stripped == "-----END CERTIFICATE-----":
            break
        if inside and stripped:
            body_lines.append(stripped)
    if not body_lines:
        raise CertificateError("certificate PEM content is invalid.")
    try:
        der = base64.b64decode("".join(body_lines), validate=True)
    except (ValueError, TypeError) as exc:
        raise CertificateError(
            "certificate PEM content is invalid."
        ) from exc
    return hashlib.sha256(der).hexdigest()


def _openssl() -> str:
    path = shutil.which("openssl")
    if path is None:
        raise CertificateError(
            "OpenSSL command-line tool is required to create the "
            "local server certificate but was not found."
        )
    return path


def _run_openssl(args: list[str]) -> str:
    completed = subprocess.run(
        [_openssl(), *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if completed.returncode != 0:
        raise CertificateError(
            "OpenSSL failed while handling the server certificate."
        )
    return completed.stdout


def normalize_san_name(value: str) -> str:
    """Canonicalize one SAN entry (compressed IP / lowercase DNS).

    OpenSSL prints IPv6 SANs expanded (0:0:...:1); without this,
    a certificate for ::1 never matches the canonical bind host.
    """

    text = value.strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.casefold()


def canonical_bind_host(bind_host: str) -> str:
    try:
        return str(ipaddress.ip_address(bind_host.strip()))
    except ValueError:
        return bind_host.strip()


def _subject_alt_names(cert_path: Path) -> tuple[str, ...]:
    try:
        output = _run_openssl(
            [
                "x509",
                "-in",
                str(cert_path),
                "-noout",
                "-ext",
                "subjectAltName",
            ]
        )
    except CertificateError:
        return ()
    names: list[str] = []
    for token in output.replace("\n", ",").split(","):
        token = token.strip()
        if token.startswith("IP Address:"):
            names.append(
                normalize_san_name(token.removeprefix("IP Address:"))
            )
        elif token.startswith("DNS:"):
            names.append(
                normalize_san_name(token.removeprefix("DNS:"))
            )
    return tuple(names)


def subject_alt_names_of(cert_path: Path) -> tuple[str, ...]:
    """Normalized SANs of a certificate file (empty if unreadable)."""

    return _subject_alt_names(cert_path)


def certificate_covers_bind(
    certificate: CertificateInfo, bind_host: str
) -> bool:
    return canonical_bind_host(bind_host) in {
        normalize_san_name(name)
        for name in certificate.subject_alt_names
    }


def validate_certificate_covers_bind(
    certificate: CertificateInfo, bind_host: str
) -> None:
    """Fail closed when the certificate does not cover the bind."""

    if not certificate_covers_bind(certificate, bind_host):
        raise CertificateError(
            "certificate does not cover bind address "
            f"{canonical_bind_host(bind_host)}; rotate it explicitly "
            "(pairing will be required again) or use the original "
            "bind address."
        )


def _check_not_expired(cert_path: Path) -> None:
    output = _run_openssl(
        ["x509", "-in", str(cert_path), "-noout", "-enddate"]
    ).strip()
    # Format: notAfter=Dec 26 01:00:00 2028 GMT
    value = output.removeprefix("notAfter=").strip()
    try:
        expires = datetime.strptime(
            value, "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=UTC)
    except ValueError as exc:
        raise CertificateError(
            "could not parse certificate expiry."
        ) from exc
    if expires <= datetime.now(UTC):
        raise CertificateError(
            "server certificate has expired; rotate it explicitly "
            "and pair devices again."
        )


def load_certificate(data_dir: Path) -> CertificateInfo | None:
    """Load and validate an existing certificate, if present."""

    cert_path, key_path = certificate_paths(data_dir)
    if not cert_path.exists() and not key_path.exists():
        return None
    if cert_path.is_symlink() or key_path.is_symlink():
        raise CertificateError(
            "certificate files must not be symlinks."
        )
    if not cert_path.is_file() or not key_path.is_file():
        raise CertificateError(
            "certificate and key must both exist as regular files."
        )
    if os.stat(key_path).st_mode & 0o077:
        raise CertificateError(
            "certificate private key permissions must be owner-only."
        )
    pem_text = cert_path.read_text(encoding="utf-8")
    fingerprint = fingerprint_of_pem(pem_text)
    _check_not_expired(cert_path)
    # Prove cert/key pair loads into a TLS context.
    build_tls_context(cert_path, key_path)
    return CertificateInfo(
        cert_path=cert_path,
        key_path=key_path,
        fingerprint_sha256=fingerprint,
        subject_alt_names=_subject_alt_names(cert_path),
    )


def ensure_certificate(
    data_dir: Path,
    *,
    bind_host: str,
    server_id: str,
    rotate: bool = False,
) -> CertificateInfo:
    """Create the certificate on first setup; never rotate silently.

    Explicit rotation recovers from an expired certificate, a
    cert/key mismatch, a corrupt file, or permissive key
    permissions: the old pair is replaced without being loaded.
    Symlinked cert/key paths are still refused even when rotating,
    so rotation can never be redirected through a symlink.
    """

    from home_server.apk_store import (
        ApkStoreError,
        prepare_data_directory,
    )

    try:
        prepare_data_directory(data_dir)
    except ApkStoreError as exc:
        raise CertificateError(str(exc)) from exc
    bind_host = canonical_bind_host(bind_host)
    cert_path, key_path = certificate_paths(data_dir)
    if cert_path.is_symlink() or key_path.is_symlink():
        raise CertificateError(
            "certificate files must not be symlinks."
        )
    existing = None if rotate else load_certificate(data_dir)
    if existing is not None and not rotate:
        validate_certificate_covers_bind(existing, bind_host)
        return existing

    tmp_cert = data_dir / ".server-cert.pem.tmp"
    tmp_key = data_dir / ".server-key.pem.tmp"
    for tmp in (tmp_cert, tmp_key):
        if tmp.is_symlink() or tmp.exists():
            tmp.unlink()
        fd = os.open(
            tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        os.close(fd)
    san_entries = [f"IP:{bind_host}"]
    if bind_host != "127.0.0.1":
        san_entries.append("IP:127.0.0.1")
    san_entries.append("DNS:localhost")
    short_id = server_id.removeprefix("alcyone-")[:12]
    try:
        _run_openssl(
            [
                "req",
                "-x509",
                "-newkey",
                "rsa:3072",
                "-sha256",
                "-days",
                "825",
                "-nodes",
                "-keyout",
                str(tmp_key),
                "-out",
                str(tmp_cert),
                "-subj",
                f"/CN=ALCYONE-{short_id}",
                "-addext",
                f"subjectAltName={','.join(san_entries)}",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "-addext",
                "extendedKeyUsage=serverAuth",
            ]
        )
        os.chmod(tmp_key, 0o600)
        os.chmod(tmp_cert, 0o600)
        os.replace(tmp_key, key_path)
        os.replace(tmp_cert, cert_path)
        os.chmod(key_path, 0o600)
        os.chmod(cert_path, 0o600)
    finally:
        for tmp in (tmp_cert, tmp_key):
            if tmp.exists() and not tmp.is_symlink():
                tmp.unlink()
    created = load_certificate(data_dir)
    if created is None:  # pragma: no cover - defensive
        raise CertificateError("certificate creation failed.")
    validate_certificate_covers_bind(created, bind_host)
    return created


def build_tls_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(
            certfile=str(cert_path), keyfile=str(key_path)
        )
    except (ssl.SSLError, OSError) as exc:
        raise CertificateError(
            "certificate/key pair could not be loaded."
        ) from exc
    return context
