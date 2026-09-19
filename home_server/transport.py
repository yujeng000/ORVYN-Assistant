"""Private Home Server to Agent transport abstraction."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Protocol

from agents.transport import (
    AgentTransport,
    AgentTransportError,
)
from home_server.contracts import (
    ControllerAuthenticationMetadata,
    RemoteToolRequest,
    RemoteToolResult,
)
from home_server.identity import ServerIdentity
from interfaces.agent import (
    AgentRequest,
    AgentResponse,
)
from tool_runtime.contracts import ToolValue


def _utc_now() -> datetime:
    return datetime.now(UTC)


class SecureTransportMode(StrEnum):
    LOCAL_LAN = "local_lan"
    PRIVATE_VPN = "private_vpn"
    FUTURE_REMOTE = "future_remote"


@dataclass(frozen=True, slots=True)
class SecureTransportConfiguration:
    mode: SecureTransportMode
    encryption_required: bool = True
    public_listener: bool = False

    def __post_init__(self) -> None:
        if not self.encryption_required:
            raise ValueError(
                "secure transport requires encryption."
            )

        if self.public_listener:
            raise ValueError(
                "public Agent listener is forbidden."
            )


class RemoteEndpoint(Protocol):
    def handle(
        self,
        request: object,
    ) -> RemoteToolResult:
        ...


class SecureRemoteAgentTransport(AgentTransport):
    """In-process PHASE 9 transport adapter.

    It models the protocol boundary but does not open a network
    listener and must not be called real second-PC networking.
    """

    def __init__(
        self,
        *,
        server: ServerIdentity,
        controller_authentication_factory: Callable[
            [str],
            ControllerAuthenticationMetadata,
        ],
        endpoint: RemoteEndpoint,
        configuration: SecureTransportConfiguration,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._server = server
        self._authentication_factory = (
            controller_authentication_factory
        )
        self._endpoint = endpoint
        self._configuration = configuration
        self._clock = clock

    def send(
        self,
        request: AgentRequest,
        *,
        timeout_seconds: float,
    ) -> AgentResponse:
        if timeout_seconds <= 0:
            raise AgentTransportError(
                "timeout_seconds must be positive."
            )

        dispatch_at = self._clock()

        if dispatch_at.tzinfo is None:
            raise AgentTransportError(
                "transport clock must be timezone-aware."
            )

        transport_expires_at = (
            dispatch_at
            + timedelta(seconds=timeout_seconds)
        )

        if request.expires_at is not None:
            if request.expires_at <= dispatch_at:
                raise AgentTransportError(
                    "Agent request has expired."
                )

            remote_expires_at = min(
                request.expires_at,
                transport_expires_at,
            )
            remote_timestamp = request.timestamp
        else:
            # Preserve PHASE 9 behavior for legacy callers.
            remote_expires_at = transport_expires_at
            remote_timestamp = dispatch_at

        remote_request = RemoteToolRequest(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            controller_id=self._server.server_id,
            agent_id=request.agent_id,
            tool_id=request.action,
            capability=request.requested_capability,
            timestamp=remote_timestamp,
            expires_at=remote_expires_at,
            controller_authentication=(
                self._authentication_factory(
                    request.request_id
                )
            ),
            agent_authentication=request.authentication,
            payload=tuple(
                ToolValue(name=name, value=value)
                for name, value
                in request.parameters.items()
            ),
            target=request.target,
        )

        result = self._endpoint.handle(remote_request)

        return AgentResponse(
            protocol_version=result.protocol_version,
            request_id=result.request_id,
            agent_id=result.agent_id,
            status=result.status,
            timestamp=result.timestamp,
            result=(
                {
                    item.name: item.value
                    for item in result.result
                }
                if result.result
                else None
            ),
            error=result.error,
        )
