"""HTTPS listener for the ALCYONE APK backend.

Binds only to a specific loopback/private-LAN/VPN address (never a
wildcard or public address), requires TLS 1.2+, and enforces request
line, header, body, timeout, and concurrency limits before handing
the request to the JSON API.  Cleartext HTTP is never served.

The listening socket itself is never TLS-wrapped: ``accept`` returns
raw sockets, a bounded semaphore is acquired before a worker thread
starts, and the TLS handshake runs in that worker with an explicit
timeout.  A slowloris handshake therefore cannot block the accept
loop or other connections.  Request parsing is manual and bounded
(raw line/header caps during parsing, an absolute deadline covering
handshake + headers + body, duplicate sensitive headers rejected).
"""

import ipaddress
import json
import logging
import socket
import socketserver
import ssl
import threading
import time
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any, Protocol

from home_server.apk_contracts import MAX_BODY_BYTES, MAX_RESPONSE_BYTES
from home_server.certificates import (
    CertificateError,
    build_tls_context,
    canonical_bind_host,
    subject_alt_names_of,
)

logger = logging.getLogger("alcyone.apk_server")

_ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",  # CGNAT / common VPN overlay range
        "::1/128",
        "fc00::/7",  # IPv6 unique local (LAN/VPN)
    )
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

MAX_HEADER_COUNT = 50
MAX_HEADER_BYTES = 16_384
MAX_HEADER_LINE_BYTES = 8_192
MAX_REQUEST_LINE_BYTES = 8_192
MAX_PATH_CHARS = 2_048

_DUPLICATE_FORBIDDEN = frozenset(
    {
        "authorization",
        "content-type",
        "content-length",
        "transfer-encoding",
        "host",
        "x-request-id",
        "x-protocol-version",
        "x-timestamp",
    }
)
_HEADER_NAME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
)


class ApiDispatch(Protocol):
    def handle(
        self,
        *,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        client_ip: str,
    ) -> tuple[int, dict[str, object]]:
        ...


def validate_bind_host(host: str) -> str:
    """Accept only a specific loopback/LAN/VPN IP literal."""

    try:
        address = ipaddress.ip_address(host.strip())
    except ValueError:
        raise ValueError(
            "bind host must be a specific IP address "
            "(loopback, LAN, or VPN), not a hostname."
        ) from None
    if address.is_unspecified or address.is_multicast:
        raise ValueError("wildcard/multicast bind is forbidden.")
    if not any(address in network for network in _ALLOWED_NETWORKS):
        raise ValueError(
            "bind host must be loopback, private LAN, or VPN; "
            "public binding is forbidden."
        )
    return str(address)


def is_cgnat_host(host: str) -> bool:
    """True for 100.64.0.0/10 (VPN overlay or ISP CGNAT)."""

    try:
        return ipaddress.ip_address(host) in _CGNAT_NETWORK
    except ValueError:
        return False


class _RequestError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _canonical_client_ip(value: object) -> str:
    text = str(value).split("%", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        return str(mapped)
    return str(address)


class _ConnectionLimiter:
    """Global connection cap with a per-IP cap inside it.

    The per-IP slot is reserved first, so one address filling its
    share with slow handshakes cannot consume the whole global
    semaphore and close the server to every other address.
    """

    def __init__(
        self,
        *,
        max_connections: int,
        max_connections_per_ip: int,
    ) -> None:
        if max_connections <= 0 or max_connections_per_ip <= 0:
            raise ValueError("connection limits must be positive.")
        self._max_per_ip = min(
            max_connections_per_ip, max_connections
        )
        self._semaphore = threading.BoundedSemaphore(max_connections)
        self._lock = threading.Lock()
        self._per_ip: dict[str, int] = {}

    def acquire(self, client_ip: str) -> bool:
        key = _canonical_client_ip(client_ip)
        with self._lock:
            if self._per_ip.get(key, 0) >= self._max_per_ip:
                return False
            if not self._semaphore.acquire(blocking=False):
                return False
            self._per_ip[key] = self._per_ip.get(key, 0) + 1
            return True

    def release(self, client_ip: str) -> None:
        key = _canonical_client_ip(client_ip)
        with self._lock:
            count = self._per_ip.get(key, 0)
            if count <= 1:
                self._per_ip.pop(key, None)
            else:
                self._per_ip[key] = count - 1
        self._semaphore.release()


class _BoundedThreadingHTTPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[socketserver.BaseRequestHandler],
        *,
        api: ApiDispatch,
        tls_context: ssl.SSLContext,
        max_connections: int = 32,
        max_connections_per_ip: int = 8,
        handshake_timeout: float = 5.0,
        request_deadline: float = 10.0,
    ) -> None:
        self.api = api
        self.tls_context = tls_context
        self.handshake_timeout = handshake_timeout
        self.request_deadline = request_deadline
        self._limiter = _ConnectionLimiter(
            max_connections=max_connections,
            max_connections_per_ip=max_connections_per_ip,
        )
        super().__init__(server_address, handler_class)

    def process_request(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        # Per-IP + global caps in front of the worker thread:
        # excess raw connections are dropped before any TLS work.
        client_ip = (
            str(client_address[0])
            if isinstance(client_address, tuple) and client_address
            else ""
        )
        if not self._limiter.acquire(client_ip):
            with suppress(Exception):
                if isinstance(request, socket.socket):
                    request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._limiter.release(client_ip)
            raise

    def process_request_thread(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: Any,
    ) -> None:
        client_ip = (
            str(client_address[0])
            if isinstance(client_address, tuple) and client_address
            else ""
        )
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._limiter.release(client_ip)

    def handle_error(
        self,
        request: Any,
        client_address: Any,
    ) -> None:
        # Never log tracebacks/paths/headers from malformed or
        # cleartext probes against the TLS port.
        _ = request, client_address


class _Handler(socketserver.BaseRequestHandler):
    server: _BoundedThreadingHTTPServer

    def handle(self) -> None:
        deadline = time.monotonic() + self.server.request_deadline
        raw: socket.socket = self.request
        try:
            raw.settimeout(self.server.handshake_timeout)
            tls = self.server.tls_context.wrap_socket(
                raw,
                server_side=True,
                do_handshake_on_connect=False,
            )
            try:
                tls.settimeout(
                    max(0.1, min(
                        self.server.handshake_timeout,
                        deadline - time.monotonic(),
                    ))
                )
                tls.do_handshake()
            except (ssl.SSLError, OSError):
                with suppress(Exception):
                    tls.close()
                return
            self._connection = tls
            self._buffer = b""
            self._deadline = deadline
            try:
                self._dispatch()
            finally:
                # Half-close then briefly drain: a client still
                # sending an oversize body must receive the 413
                # instead of a reset/broken pipe.  Bounded by
                # bytes and time, and skipped past the deadline.
                with suppress(Exception):
                    tls.shutdown(socket.SHUT_WR)
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    with suppress(Exception):
                        tls.settimeout(min(0.5, remaining))
                        drained = 0
                        while drained <= 262_144:
                            chunk = tls.recv(16_384)
                            if not chunk:
                                break
                            drained += len(chunk)
                with suppress(Exception):
                    tls.close()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return
        except Exception:
            with suppress(Exception):
                self._send_error_json(500, "Internal server error.")

    # -- bounded reading -------------------------------------------------

    def _recv_more(self) -> bool:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request deadline exceeded")
        self._connection.settimeout(remaining)
        chunk = self._connection.recv(16_384)
        if not chunk:
            return False
        self._buffer += chunk
        return True

    def _read_line(self, limit: int) -> bytes:
        while b"\n" not in self._buffer:
            if len(self._buffer) > limit:
                raise _RequestError(431, "Request line is too long.")
            if not self._recv_more():
                break
        line, separator, rest = self._buffer.partition(b"\n")
        if separator:
            self._buffer = rest
            line = line.rstrip(b"\r")
        else:
            line, self._buffer = self._buffer, b""
            line = line.rstrip(b"\r")
        if len(line) > limit:
            raise _RequestError(431, "Request line is too long.")
        return line

    def _read_exactly(self, count: int) -> bytes:
        while len(self._buffer) < count:
            if not self._recv_more():
                break
        body, self._buffer = (
            self._buffer[:count],
            self._buffer[count:],
        )
        return body

    # -- dispatch ----------------------------------------------------------

    def _dispatch(self) -> None:
        try:
            method, path, headers, body = self._parse_request()
        except _RequestError as error:
            self._send_error_json(error.status, error.message)
            return
        except (TimeoutError, ConnectionResetError):
            return
        if method not in ("GET", "POST"):
            self._send_error_json(405, "Method not allowed.")
            return
        client_ip = str(self.client_address[0])
        status, envelope = self.server.api.handle(
            method=method,
            path=path,
            headers=headers,
            body=body,
            client_ip=client_ip,
        )
        logger.info("%s %s", method, status)
        self._send_json(status, envelope)

    def _parse_request(
        self,
    ) -> tuple[str, str, dict[str, str], bytes]:
        request_line = self._read_line(MAX_REQUEST_LINE_BYTES)
        if not request_line:
            raise _RequestError(400, "Empty request.")
        try:
            parts = request_line.decode("ascii").split(" ")
        except UnicodeDecodeError:
            raise _RequestError(
                400, "Malformed request line."
            ) from None
        if len(parts) != 3:
            raise _RequestError(400, "Malformed request line.")
        method, path, version = parts
        if version not in ("HTTP/1.1", "HTTP/1.0"):
            raise _RequestError(400, "Unsupported HTTP version.")
        if not method.isalpha() or not method.isupper():
            raise _RequestError(400, "Malformed method.")
        if not path.startswith("/") or len(path) > MAX_PATH_CHARS:
            raise _RequestError(414, "Request path is too long.")

        headers: dict[str, str] = {}
        total = 0
        while True:
            line = self._read_line(MAX_HEADER_LINE_BYTES)
            if line == b"":
                break
            total += len(line) + 2
            if total > MAX_HEADER_BYTES:
                raise _RequestError(
                    431, "Request headers are too large."
                )
            if len(headers) >= MAX_HEADER_COUNT:
                raise _RequestError(
                    431, "Request headers are too large."
                )
            if line[:1] in (b" ", b"\t"):
                raise _RequestError(
                    400, "Folded headers are not accepted."
                )
            name_raw, separator, value_raw = line.partition(b":")
            if not separator:
                raise _RequestError(400, "Malformed header.")
            try:
                name = name_raw.decode("ascii")
                value = value_raw.decode("latin-1").strip()
            except UnicodeDecodeError:
                raise _RequestError(
                    400, "Malformed header."
                ) from None
            if not name or any(
                char not in _HEADER_NAME_CHARS for char in name
            ):
                raise _RequestError(400, "Malformed header name.")
            key = name.casefold()
            if key in headers and key in _DUPLICATE_FORBIDDEN:
                raise _RequestError(
                    400, f"Duplicate {name} header."
                )
            if key not in headers:
                headers[key] = value

        if "transfer-encoding" in headers:
            raise _RequestError(
                400, "Chunked transfer encoding is not accepted."
            )
        body = b""
        length_raw = headers.get("content-length")
        if method == "POST":
            if length_raw is None:
                raise _RequestError(
                    411, "Content-Length is required."
                )
            length = _parse_content_length(length_raw)
            if length > MAX_BODY_BYTES:
                raise _RequestError(
                    413, "Request body is too large."
                )
            body = self._read_exactly(length)
            if len(body) != length:
                raise _RequestError(400, "Incomplete request body.")
        elif length_raw is not None and length_raw.strip() not in (
            "",
            "0",
        ):
            raise _RequestError(
                400, "GET requests must not carry a body."
            )
        return method, path, headers, body

    # -- responses -----------------------------------------------------------

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json(
            status,
            {
                "protocol_version": "1.0",
                "request_id": "unknown",
                "error": {
                    "code": "INVALID_REQUEST",
                    "message": message,
                },
            },
        )

    def _send_json(
        self,
        status: int,
        envelope: dict[str, object],
    ) -> None:
        payload = json.dumps(
            envelope, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        if len(payload) > MAX_RESPONSE_BYTES:
            payload = json.dumps(
                {
                    "protocol_version": "1.0",
                    "request_id": "unknown",
                    "error": {
                        "code": "INTERNAL_ERROR",
                        "message": "Response is too large.",
                    },
                },
                separators=(",", ":"),
            ).encode("utf-8")
            status = 500
        reason = {
            200: "OK",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
            409: "Conflict",
            411: "Length Required",
            413: "Payload Too Large",
            414: "URI Too Long",
            415: "Unsupported Media Type",
            429: "Too Many Requests",
            431: "Request Header Fields Too Large",
            500: "Internal Server Error",
            502: "Bad Gateway",
            503: "Service Unavailable",
        }.get(status, "Error")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Cache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Referrer-Policy: no-referrer\r\n"
            "Content-Security-Policy: default-src 'none'\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        remaining = max(
            1.0, self._deadline - time.monotonic()
        ) if hasattr(self, "_deadline") else 10.0
        self._connection.settimeout(remaining)
        self._connection.sendall(head + payload)


def _parse_content_length(value: str) -> int:
    text = value.strip()
    if not text.isdigit():
        raise _RequestError(400, "Invalid Content-Length.")
    return int(text)


class ApkHttpsServer:
    """TLS-wrapped bounded HTTP server for the APK API."""

    def __init__(
        self,
        *,
        api: ApiDispatch,
        bind_host: str,
        port: int,
        cert_path: Path,
        key_path: Path,
        max_connections: int = 32,
        max_connections_per_ip: int = 8,
        socket_timeout: float = 10.0,
        handshake_timeout: float = 5.0,
    ) -> None:
        self._bind_host = validate_bind_host(bind_host)
        if not 0 <= port <= 65_535:
            raise ValueError("invalid port.")
        self._port = port
        self._cert_path = cert_path
        self._key_path = key_path
        self._max_connections = max_connections
        self._max_connections_per_ip = max_connections_per_ip
        self._socket_timeout = socket_timeout
        self._handshake_timeout = handshake_timeout
        self._api = api
        self._server: _BoundedThreadingHTTPServer | None = None

    @property
    def bind_host(self) -> str:
        return self._bind_host

    @property
    def port(self) -> int:
        if self._server is not None:
            return int(self._server.server_address[1])
        return self._port

    @property
    def url(self) -> str:
        host = self._bind_host
        if ":" in host:
            host = f"[{host}]"
        return f"https://{host}:{self.port}"

    def start(self) -> None:
        if self._server is not None:
            raise RuntimeError("server is already started.")
        # Fail closed: never serve a certificate that does not
        # cover the bind address (normalized SAN comparison).
        if canonical_bind_host(self._bind_host) not in (
            subject_alt_names_of(self._cert_path)
        ):
            raise CertificateError(
                "certificate does not cover bind address "
                f"{self._bind_host}; rotate it explicitly "
                "(pairing will be required again) or use the "
                "original bind address."
            )
        context = build_tls_context(self._cert_path, self._key_path)
        server_class: type[_BoundedThreadingHTTPServer] = (
            _BoundedThreadingHTTPServer
        )
        if ":" in self._bind_host:
            server_class = type(
                "_BoundedThreadingHTTPServerV6",
                (_BoundedThreadingHTTPServer,),
                {"address_family": socket.AF_INET6},
            )
        # Raw listening socket: handshake happens in worker threads.
        self._server = server_class(
            (self._bind_host, self._port),
            _Handler,
            api=self._api,
            tls_context=context,
            max_connections=self._max_connections,
            max_connections_per_ip=self._max_connections_per_ip,
            handshake_timeout=self._handshake_timeout,
            request_deadline=self._socket_timeout,
        )

    def serve_forever(self) -> None:
        if self._server is None:
            self.start()
        assert self._server is not None
        self._server.serve_forever(poll_interval=0.25)

    def shutdown(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def serve_in_thread(self) -> threading.Thread:
        if self._server is None:
            self.start()
        thread = threading.Thread(
            target=self.serve_forever,
            name="alcyone-apk-https",
            daemon=True,
        )
        thread.start()
        return thread
