"""Defense-in-depth endpoint for controlled PC Agents."""

from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime

from agents.identity import AgentRegistry, AgentStatus
from home_server.action_binding import (
    is_controlled_pc_action,
    validate_controlled_target,
)
from home_server.audit import (
    HomeServerAuditEvent,
    HomeServerAuditEventType,
    HomeServerAuditSink,
)
from home_server.contracts import (
    RemoteToolRequest,
    RemoteToolResult,
)
from home_server.controller_auth import (
    ControllerAuthenticator,
    ControllerRegistry,
    ControllerStatus,
)
from home_server.replay import ReplayStore
from interfaces.agent import AgentResponseStatus
from tool_runtime.contracts import ToolAvailability
from tool_runtime.execution import (
    ToolExecutionBoundary,
    ToolInputValidationError,
)
from tool_runtime.registry import ToolRegistry
from tool_runtime.validation import (
    validate_input,
    validate_output,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class RemoteAgentEndpoint:
    """Restricted Agent endpoint.

    It does not own global policy. It accepts only authenticated
    Home Server requests and revalidates execution constraints.
    """

    def __init__(
        self,
        *,
        local_agent_id: str,
        protocol_version: str,
        agents: AgentRegistry,
        controllers: ControllerRegistry,
        controller_authenticator: ControllerAuthenticator,
        tools: ToolRegistry,
        execution_boundary: ToolExecutionBoundary,
        replay: ReplayStore,
        audit: HomeServerAuditSink,
        max_payload_chars: int = 4096,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if not local_agent_id.strip():
            raise ValueError(
                "local_agent_id must not be empty."
            )

        if not protocol_version.strip():
            raise ValueError(
                "protocol_version must not be empty."
            )

        if max_payload_chars <= 0:
            raise ValueError(
                "max_payload_chars must be positive."
            )

        self._local_agent_id = local_agent_id
        self._protocol_version = protocol_version
        self._agents = agents
        self._controllers = controllers
        self._controller_authenticator = controller_authenticator
        self._tools = tools
        self._execution_boundary = execution_boundary
        self._replay = replay
        self._audit = audit
        self._max_payload_chars = max_payload_chars
        self._clock = clock

    def handle(
        self,
        request: object,
    ) -> RemoteToolResult:
        if not isinstance(request, RemoteToolRequest):
            return self._deny_malformed()

        self._record(
            request,
            HomeServerAuditEventType.REMOTE_REQUESTED,
            "Remote request received.",
        )

        if request.protocol_version != self._protocol_version:
            return self._deny(
                request,
                "Unsupported protocol version.",
            )

        if request.agent_id != self._local_agent_id:
            return self._deny(
                request,
                "Remote request targets another Agent.",
            )

        now = self._clock()

        if request.timestamp > now:
            return self._deny(
                request,
                "Remote request timestamp is in the future.",
            )

        if request.expires_at <= now:
            return self._deny(
                request,
                "Remote request expired.",
            )

        agent = self._agents.get(request.agent_id)

        if agent is None:
            return self._deny(
                request,
                "Unknown Agent.",
            )

        if agent.status is not AgentStatus.AUTHORIZED:
            return self._deny(
                request,
                "Agent is not authorized.",
            )

        if (
            request.agent_authentication.credential_id
            != agent.credential_id
        ):
            return self._deny(
                request,
                "Agent credential identity mismatch.",
            )

        controller = self._controllers.get(
            request.controller_id
        )

        if controller is None:
            return self._deny(
                request,
                "Unknown controller.",
            )

        if controller.status is not ControllerStatus.AUTHORIZED:
            return self._deny(
                request,
                "Controller is revoked.",
            )

        if (
            request.controller_authentication.credential_id
            != controller.credential_id
        ):
            return self._deny(
                request,
                "Controller credential identity mismatch.",
            )

        try:
            authentication = (
                self._controller_authenticator.authenticate(
                    request,
                    controller,
                )
            )
        except Exception:
            return self._deny(
                request,
                "Controller authentication failed closed.",
            )

        if not authentication.authenticated:
            return self._deny(
                request,
                "Controller authentication denied.",
            )

        if authentication.controller_id != request.controller_id:
            return self._deny(
                request,
                "Controller identity mismatch.",
            )

        tool = self._tools.get(request.tool_id)

        if tool is None:
            return self._deny(
                request,
                "Remote tool is not registered.",
            )

        if tool.availability is not ToolAvailability.ENABLED:
            return self._deny(
                request,
                "Remote tool is disabled.",
            )

        if request.capability != tool.capability:
            return self._deny(
                request,
                "Remote capability mismatch.",
            )

        if tool.capability not in agent.granted_capabilities:
            return self._deny(
                request,
                "Agent capability is not granted.",
            )

        if is_controlled_pc_action(request.tool_id):
            if request.target is None:
                return self._deny(
                    request,
                    "Controlled action target is required.",
                )

            if not validate_controlled_target(
                tool_id=request.tool_id,
                target=request.target,
                payload=request.payload,
            ):
                return self._deny(
                    request,
                    "Controlled action target binding mismatch.",
                )
        elif request.target is not None:
            return self._deny(
                request,
                "Target is not valid for this tool.",
            )

        validation_error = validate_input(
            tool,
            request.payload,
            max_chars=self._max_payload_chars,
        )

        if validation_error is not None:
            return self._deny(
                request,
                "Remote payload validation failed.",
            )

        if not self._replay.claim(
            request.request_id,
            expires_at=request.expires_at,
            now=now,
        ):
            return self._deny(
                request,
                "Replay request denied.",
            )

        self._record(
            request,
            HomeServerAuditEventType.REMOTE_STARTED,
            "Remote safe execution started.",
        )

        try:
            output = self._execution_boundary.execute(
                tool,
                request.payload,
            )
        except ToolInputValidationError:
            return self._deny(
                request,
                "Safe tool input validation failed.",
            )
        except Exception:
            return self._failure(
                request,
                "Remote safe execution failed.",
            )

        output_error = validate_output(
            tool,
            output,
            max_chars=self._max_payload_chars,
        )

        if output_error is not None:
            return self._failure(
                request,
                "Remote tool produced invalid output.",
            )

        self._record(
            request,
            HomeServerAuditEventType.REMOTE_SUCCEEDED,
            "Remote safe execution completed.",
        )

        return RemoteToolResult(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            agent_id=request.agent_id,
            tool_id=request.tool_id,
            status=AgentResponseStatus.SUCCESS,
            timestamp=self._clock(),
            result=output,
        )

    def _deny_malformed(self) -> RemoteToolResult:
        return RemoteToolResult(
            protocol_version="unknown",
            request_id="<invalid>",
            agent_id=self._local_agent_id,
            tool_id="<invalid>",
            status=AgentResponseStatus.DENIED,
            timestamp=self._clock(),
            error="Malformed remote request.",
        )

    def _deny(
        self,
        request: RemoteToolRequest,
        reason: str,
    ) -> RemoteToolResult:
        self._record(
            request,
            HomeServerAuditEventType.REMOTE_DENIED,
            reason,
        )

        return RemoteToolResult(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            agent_id=request.agent_id,
            tool_id=request.tool_id,
            status=AgentResponseStatus.DENIED,
            timestamp=self._clock(),
            error=reason,
        )

    def _failure(
        self,
        request: RemoteToolRequest,
        reason: str,
    ) -> RemoteToolResult:
        self._record(
            request,
            HomeServerAuditEventType.REMOTE_FAILED,
            reason,
        )

        return RemoteToolResult(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            agent_id=request.agent_id,
            tool_id=request.tool_id,
            status=AgentResponseStatus.ERROR,
            timestamp=self._clock(),
            error=reason,
        )

    def _record(
        self,
        request: RemoteToolRequest,
        event_type: HomeServerAuditEventType,
        reason: str,
    ) -> None:
        with suppress(Exception):
            self._audit.record(
                HomeServerAuditEvent(
                    timestamp=self._clock(),
                    event_type=event_type,
                    agent_id=request.agent_id,
                    request_id=request.request_id,
                    controller_id=request.controller_id,
                    tool_id=request.tool_id,
                    reason=reason,
                )
            )
