"""Portable Home Server identity and configuration."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ServerIdentity:
    server_id: str
    protocol_version: str

    def __post_init__(self) -> None:
        if not self.server_id.strip():
            raise ValueError("server_id must not be empty.")

        if not self.protocol_version.strip():
            raise ValueError(
                "protocol_version must not be empty."
            )


@dataclass(frozen=True, slots=True)
class ServerConfiguration:
    identity: ServerIdentity
    deployment_label: str = "home-server"

    def __post_init__(self) -> None:
        if not self.deployment_label.strip():
            raise ValueError(
                "deployment_label must not be empty."
            )
