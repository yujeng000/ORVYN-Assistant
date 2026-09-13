"""HTTPS transport configuration contract.

PHASE 6 does not start a real network listener.
"""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class HttpsTransportConfig:
    bind_host: str = "127.0.0.1"
    port: int = 8443
    tls_required: bool = True

    def __post_init__(self) -> None:
        if self.bind_host == "0.0.0.0":
            raise ValueError("public wildcard binding is forbidden.")

        if not 1 <= self.port <= 65535:
            raise ValueError("invalid HTTPS port.")

        if not self.tls_required:
            raise ValueError("TLS cannot be disabled for HTTPS transport.")
