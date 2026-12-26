"""Subfase 2A HTTPS transport tests (real local TLS, loopback)."""

import hashlib
import http.client
import json
import socket
import ssl
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import pytest

from home_server.certificates import (
    CertificateError,
    ensure_certificate,
    fingerprint_of_pem,
)
from home_server.http_server import ApkHttpsServer, validate_bind_host
from home_server.runtime import ServerSettings, build_runtime


def test_bind_host_policy() -> None:
    assert validate_bind_host("127.0.0.1") == "127.0.0.1"
    assert validate_bind_host("192.168.1.10") == "192.168.1.10"
    assert validate_bind_host("10.0.0.5") == "10.0.0.5"
    assert validate_bind_host("100.64.1.2") == "100.64.1.2"
    assert validate_bind_host("::1") == "::1"
    for forbidden in (
        "0.0.0.0",
        "::",
        "8.8.8.8",
        "203.0.113.10",
        "localhost",
        "example.com",
        "",
    ):
        with pytest.raises(ValueError):
            validate_bind_host(forbidden)


def test_certificate_generation_and_fingerprint(tmp_path: Path) -> None:
    info = ensure_certificate(
        tmp_path, bind_host="127.0.0.1", server_id="alcyone-test123"
    )
    assert info.key_path.stat().st_mode & 0o077 == 0
    pem = info.cert_path.read_text(encoding="utf-8")
    assert fingerprint_of_pem(pem) == info.fingerprint_sha256
    assert "127.0.0.1" in info.subject_alt_names

    again = ensure_certificate(
        tmp_path, bind_host="127.0.0.1", server_id="alcyone-test123"
    )
    assert again.fingerprint_sha256 == info.fingerprint_sha256

    with pytest.raises(CertificateError):
        ensure_certificate(
            tmp_path,
            bind_host="192.168.1.10",
            server_id="alcyone-test123",
        )

    rotated = ensure_certificate(
        tmp_path,
        bind_host="192.168.1.10",
        server_id="alcyone-test123",
        rotate=True,
    )
    assert rotated.fingerprint_sha256 != info.fingerprint_sha256
    assert "192.168.1.10" in rotated.subject_alt_names


def _https_request(
    port: int,
    method: str,
    path: str,
    body: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any], bytes]:
    context = ssl._create_unverified_context()
    connection = http.client.HTTPSConnection(
        "127.0.0.1", port, timeout=5, context=context
    )
    payload = json.dumps(body).encode() if body is not None else None
    effective = {"Content-Type": "application/json"}
    if headers:
        effective.update(headers)
    connection.request(method, path, body=payload, headers=effective)
    assert connection.sock is not None
    der = connection.sock.getpeercert(binary_form=True)
    assert isinstance(der, bytes)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, cast(dict[str, Any], json.loads(data)), der


def test_https_end_to_end_and_cleartext_rejected(tmp_path: Path) -> None:
    runtime = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(
            bind_host="127.0.0.1", port=8443, provider_mode="none"
        ),
    )
    server = runtime.build_https_server(port=0)
    thread = server.serve_in_thread()
    try:
        port = server.port
        assert port > 0
        assert server.url.startswith("https://127.0.0.1:")

        status, envelope, der = _https_request(port, "GET", "/healthz")
        assert status == 200
        assert envelope["data"]["status"] == "ok"
        # Fingerprint pinning material matches the served certificate.
        assert runtime.certificate is not None
        assert (
            hashlib.sha256(der).hexdigest()
            == runtime.certificate.fingerprint_sha256
        )

        code, _ = runtime.auth.create_pairing_code()
        status, envelope, _ = _https_request(
            port,
            "POST",
            "/v1/pairing/redeem",
            {
                "protocol_version": "1.0",
                "request_id": "req-http-00001",
                "timestamp": datetime.now(UTC).isoformat(),
                "pairing_code": code,
                "device_name": "HP Akbar",
                "app_version": "1.0.0",
            },
        )
        assert status == 200, envelope
        token = envelope["data"]["access_token"]

        status, envelope, _ = _https_request(
            port,
            "GET",
            "/v1/status",
            headers={
                "Authorization": f"Bearer {token}",
                "X-Request-Id": "req-http-00002",
                "X-Protocol-Version": "1.0",
                "X-Timestamp": datetime.now(UTC).isoformat(),
            },
        )
        assert status == 200
        assert envelope["data"]["device_status"] == "authorized"

        # Oversize body rejected at transport layer.
        context = ssl._create_unverified_context()
        connection = http.client.HTTPSConnection(
            "127.0.0.1", port, timeout=5, context=context
        )
        connection.request(
            "POST",
            "/v1/chat",
            body=b"x" * 70_000,
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        response.read()
        assert response.status == 413
        connection.close()

        # Chunked encoding rejected.
        connection = http.client.HTTPSConnection(
            "127.0.0.1", port, timeout=5, context=context
        )
        connection.putrequest("POST", "/v1/chat")
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Transfer-Encoding", "chunked")
        connection.endheaders()
        response = connection.getresponse()
        response.read()
        assert response.status == 400
        connection.close()

        # Cleartext HTTP to the TLS port must not produce an API reply.
        with socket.create_connection(
            ("127.0.0.1", port), timeout=5
        ) as raw:
            raw.sendall(
                b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            )
            raw.settimeout(5)
            try:
                received = raw.recv(4096)
            except (TimeoutError, ConnectionResetError):
                received = b""
            assert b'"status":"ok"' not in received
            assert b"200" not in received.split(b"\r\n", 1)[0]
    finally:
        server.shutdown()
        thread.join(timeout=5)
        runtime.close()


def test_missing_content_length_rejected(tmp_path: Path) -> None:
    runtime = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(provider_mode="none"),
    )
    server = runtime.build_https_server(port=0)
    thread = server.serve_in_thread()
    try:
        context = ssl._create_unverified_context()
        connection = http.client.HTTPSConnection(
            "127.0.0.1", server.port, timeout=5, context=context
        )
        connection.putrequest("POST", "/v1/chat")
        connection.putheader("Content-Type", "application/json")
        connection.endheaders()
        response = connection.getresponse()
        response.read()
        assert response.status == 411
        connection.close()
    finally:
        server.shutdown()
        thread.join(timeout=5)
        runtime.close()


# -- Security-review regressions --


def _raw_tls_request(port: int, payload: bytes) -> bytes:
    context = ssl._create_unverified_context()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock, context.wrap_socket(
        sock, server_hostname="127.0.0.1"
    ) as tls:
        tls.sendall(payload)
        chunks = []
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)


def test_h1_slowloris_handshake_does_not_block_legit(
    tmp_path: Path,
) -> None:
    runtime = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(provider_mode="none"),
    )
    server = runtime.build_https_server(port=0)
    thread = server.serve_in_thread()
    raw = socket.create_connection(("127.0.0.1", server.port), timeout=5)
    try:
        # Raw connection that never starts TLS (slowloris).
        started = time.monotonic()
        context = ssl._create_unverified_context()
        with socket.create_connection(
            ("127.0.0.1", server.port), timeout=5
        ) as sock, context.wrap_socket(
            sock, server_hostname="127.0.0.1"
        ) as tls:
            tls.sendall(
                b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            )
            response = tls.recv(4096)
        assert b"200" in response.split(b"\r\n", 1)[0]
        assert time.monotonic() - started < 3
    finally:
        raw.close()
        server.shutdown()
        thread.join(timeout=5)
        runtime.close()


def test_m5_duplicate_headers_unknown_method_and_slow_drip(
    tmp_path: Path,
) -> None:
    runtime = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(provider_mode="none"),
    )
    certificate = runtime.ensure_certificate()
    server = ApkHttpsServer(
        api=runtime.api,
        bind_host="127.0.0.1",
        port=0,
        cert_path=certificate.cert_path,
        key_path=certificate.key_path,
        socket_timeout=1.0,
        handshake_timeout=2.0,
    )
    thread = server.serve_in_thread()
    try:
        duplicate = _raw_tls_request(
            server.port,
            b"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Authorization: Bearer a\r\n"
            b"Authorization: Bearer b\r\n\r\n",
        )
        assert b"400" in duplicate.split(b"\r\n", 1)[0]

        duplicate_type = _raw_tls_request(
            server.port,
            b"POST /v1/chat HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 2\r\n\r\n{}",
        )
        assert b"400" in duplicate_type.split(b"\r\n", 1)[0]

        unknown = _raw_tls_request(
            server.port,
            b"FOO /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        assert b"405" in unknown.split(b"\r\n", 1)[0]

        oversize_line = _raw_tls_request(
            server.port,
            b"GET /" + b"a" * 9000 + b" HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        assert oversize_line.split(b"\r\n", 1)[0].split()[1] in (
            b"400",
            b"414",
            b"431",
        )

        # Slow-drip headers hit the absolute deadline.
        context = ssl._create_unverified_context()
        started = time.monotonic()
        with socket.create_connection(
            ("127.0.0.1", server.port), timeout=5
        ) as sock, context.wrap_socket(
            sock, server_hostname="127.0.0.1"
        ) as tls:
            tls.settimeout(5)
            tls.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n")
            closed = False
            try:
                for _ in range(20):
                    time.sleep(0.2)
                    tls.sendall(b"X-Drip: y\r\n")
            except (BrokenPipeError, ConnectionResetError):
                closed = True
            if not closed:
                try:
                    closed = tls.recv(1024) == b""
                except (ConnectionResetError, ssl.SSLError):
                    closed = True
            assert closed
        assert time.monotonic() - started < 4
    finally:
        server.shutdown()
        thread.join(timeout=5)
        runtime.close()


def test_ipv6_san_normalization(tmp_path: Path) -> None:
    expanded = "0:0:0:0:0:0:0:1"
    info = ensure_certificate(
        tmp_path, bind_host=expanded, server_id="alcyone-test123"
    )
    assert "::1" in info.subject_alt_names
    assert expanded not in info.subject_alt_names
    # Canonical and expanded forms are the same bind.
    again = ensure_certificate(
        tmp_path, bind_host="::1", server_id="alcyone-test123"
    )
    assert again.fingerprint_sha256 == info.fingerprint_sha256
    assert validate_bind_host(expanded) == "::1"
    assert ServerSettings(bind_host=expanded).bind_host == "::1"


def test_connection_limiter_per_ip_inside_global() -> None:
    from home_server.http_server import _ConnectionLimiter

    limiter = _ConnectionLimiter(
        max_connections=32, max_connections_per_ip=8
    )
    # 32 slow connections from one address: only its per-IP share
    # is admitted, other addresses still get in.
    admitted = sum(
        limiter.acquire("192.168.1.50") for _ in range(32)
    )
    assert admitted == 8
    assert limiter.acquire("192.168.1.51") is True
    assert limiter.acquire("2001:db8::1") is True
    # IPv4-mapped IPv6 counts as the same address.
    assert limiter.acquire("::ffff:192.168.1.50") is False
    limiter.release("192.168.1.50")
    assert limiter.acquire("192.168.1.50") is True
    assert len(limiter._per_ip) <= 3


def test_https_server_rejects_cert_not_covering_bind(
    tmp_path: Path,
) -> None:
    runtime = build_runtime(
        data_dir=tmp_path,
        settings=ServerSettings(provider_mode="none"),
    )
    try:
        certificate = runtime.ensure_certificate()
        server = ApkHttpsServer(
            api=runtime.api,
            bind_host="192.168.1.10",
            port=0,
            cert_path=certificate.cert_path,
            key_path=certificate.key_path,
        )
        with pytest.raises(CertificateError):
            server.start()
        # Runtime build path also fails closed on mismatch.
        runtime.settings = ServerSettings(
            bind_host="192.168.1.10", provider_mode="none"
        )
        with pytest.raises(CertificateError):
            runtime.build_https_server(port=0)
    finally:
        runtime.close()
