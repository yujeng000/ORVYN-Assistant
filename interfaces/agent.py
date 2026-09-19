"""Typed Assistant-to-Agent protocol contracts."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

type ParameterValue = str | int | float | bool | None


class AgentResponseStatus(StrEnum):
    """Result state returned through the agent protocol."""

    SUCCESS = "success"
    DENIED = "denied"
    ERROR = "error"
    TIMEOUT = "timeout"
    DISCONNECTED = "disconnected"


@dataclass(frozen=True, slots=True)
class AgentAuthenticationMetadata:
    """Opaque authentication metadata.

    Secret material itself must not be logged or persisted in audit events.
    """

    scheme: str
    credential_id: str
    assertion_id: str

    def __post_init__(self) -> None:
        if not self.scheme.strip():
            raise ValueError(
                "authentication scheme must not be empty."
            )

        if not self.credential_id.strip():
            raise ValueError(
                "credential_id must not be empty."
            )

        if not self.assertion_id.strip():
            raise ValueError(
                "assertion_id must not be empty."
            )


@dataclass(frozen=True, slots=True)
class AgentRequest:
    """Validated request sent toward one registered PC agent."""

    protocol_version: str
    request_id: str
    agent_id: str
    timestamp: datetime
    action: str
    requested_capability: str
    authentication: AgentAuthenticationMetadata
    parameters: dict[str, ParameterValue] = field(
        default_factory=dict
    )
    approval_id: str | None = None

    # PHASE 12 additions. Optional for Phase 1-11 compatibility.
    expires_at: datetime | None = None
    target: str | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("protocol_version", self.protocol_version),
            ("request_id", self.request_id),
            ("agent_id", self.agent_id),
            ("action", self.action),
            (
                "requested_capability",
                self.requested_capability,
            ),
        ):
            if not value.strip():
                raise ValueError(
                    f"{name} must not be empty."
                )

        if self.timestamp.tzinfo is None:
            raise ValueError(
                "timestamp must be timezone-aware."
            )

        if self.expires_at is not None:
            if self.expires_at.tzinfo is None:
                raise ValueError(
                    "expires_at must be timezone-aware."
                )

            if self.expires_at <= self.timestamp:
                raise ValueError(
                    "expires_at must be after timestamp."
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
class AgentResponse:
    """Typed response from an agent execution boundary."""

    protocol_version: str
    request_id: str
    agent_id: str
    status: AgentResponseStatus
    timestamp: datetime
    result: dict[str, ParameterValue] | None = None
    error: str | None = None
