"""Typed Home Server to Agent remote execution contracts."""

from dataclasses import dataclass
from datetime import datetime

from interfaces.agent import (
    AgentAuthenticationMetadata,
    AgentResponseStatus,
)
from tool_runtime.contracts import ToolValue


@dataclass(frozen=True, slots=True)
class ControllerAuthenticationMetadata:
    scheme: str
    credential_id: str
    assertion_id: str

    def __post_init__(self) -> None:
        for name, value in (
            ("scheme", self.scheme),
            ("credential_id", self.credential_id),
            ("assertion_id", self.assertion_id),
        ):
            if not value.strip():
                raise ValueError(
                    f"{name} must not be empty."
                )


@dataclass(frozen=True, slots=True)
class RemoteToolRequest:
    protocol_version: str
    request_id: str
    controller_id: str
    agent_id: str
    tool_id: str
    capability: str
    timestamp: datetime
    expires_at: datetime
    controller_authentication: ControllerAuthenticationMetadata
    agent_authentication: AgentAuthenticationMetadata
    payload: tuple[ToolValue, ...] = ()
    target: str | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("protocol_version", self.protocol_version),
            ("request_id", self.request_id),
            ("controller_id", self.controller_id),
            ("agent_id", self.agent_id),
            ("tool_id", self.tool_id),
            ("capability", self.capability),
        ):
            if not value.strip():
                raise ValueError(
                    f"{name} must not be empty."
                )

        if self.timestamp.tzinfo is None:
            raise ValueError(
                "timestamp must be timezone-aware."
            )

        if self.expires_at.tzinfo is None:
            raise ValueError(
                "expires_at must be timezone-aware."
            )

        if self.expires_at <= self.timestamp:
            raise ValueError(
                "expires_at must be after timestamp."
            )

        names = [value.name for value in self.payload]

        if len(names) != len(set(names)):
            raise ValueError(
                "duplicate remote payload fields."
            )

        if (
            self.target is not None
            and (
                not self.target
                or self.target != self.target.strip()
            )
        ):
            raise ValueError(
                "target must be a non-empty normalized string."
            )


@dataclass(frozen=True, slots=True)
class RemoteToolResult:
    protocol_version: str
    request_id: str
    agent_id: str
    tool_id: str
    status: AgentResponseStatus
    timestamp: datetime
    result: tuple[ToolValue, ...] = ()
    error: str | None = None
