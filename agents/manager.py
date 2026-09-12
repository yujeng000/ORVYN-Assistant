"""Central Agent authorization and Tool execution pipeline."""

from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime

from agents.audit import AgentAuditEvent, AgentAuditSink
from agents.authentication import AgentAuthenticator
from agents.capabilities import CapabilityRegistry
from agents.identity import AgentRegistry, AgentStatus
from agents.transport import (
    AgentDisconnectedError,
    AgentTimeoutError,
    AgentTransport,
)
from interfaces.agent import (
    AgentRequest,
    AgentResponse,
    AgentResponseStatus,
)
from interfaces.security import (
    AuthorizationDecision,
    RequestIdentity,
    SecurityRequest,
)
from sandbox.boundary import SandboxBoundary
from security.authorizer import SecurityAuthorizer
from tools.registry import ToolRegistry, validate_parameters


def _utc_now() -> datetime:
    return datetime.now(UTC)


class AgentToolManager:
    """Fail-closed Assistant-to-Agent execution boundary."""

    def __init__(
        self,
        *,
        agents: AgentRegistry,
        capabilities: CapabilityRegistry,
        tools: ToolRegistry,
        authenticator: AgentAuthenticator,
        authorizer: SecurityAuthorizer,
        sandbox: SandboxBoundary,
        transport: AgentTransport,
        audit: AgentAuditSink,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._agents = agents
        self._capabilities = capabilities
        self._tools = tools
        self._authenticator = authenticator
        self._authorizer = authorizer
        self._sandbox = sandbox
        self._transport = transport
        self._audit = audit
        self._clock = clock

    def execute(
        self,
        request: object,
        *,
        caller_identity: RequestIdentity,
    ) -> AgentResponse:
        if not isinstance(request, AgentRequest):
            return self._deny_malformed(request)

        agent = self._agents.get(request.agent_id)

        if agent is None:
            return self._deny(request, "Unknown agent.")

        if agent.status is not AgentStatus.AUTHORIZED:
            return self._deny(
                request,
                f"Agent is not authorized: {agent.status.value}.",
            )

        try:
            authentication = self._authenticator.authenticate(
                request,
                agent,
            )
        except Exception:
            return self._deny(
                request,
                "Agent authentication failed closed.",
            )

        if not authentication.authenticated:
            return self._deny(
                request,
                "Agent authentication denied.",
            )

        if authentication.agent_id != request.agent_id:
            return self._deny(
                request,
                "Authenticated identity does not match target agent.",
            )

        if request.authentication.credential_id != agent.credential_id:
            return self._deny(
                request,
                "Credential identity does not match registered agent.",
            )

        tool = self._tools.get(request.action)

        if tool is None:
            return self._deny(request, "Tool is not registered.")

        capability = self._capabilities.get(tool.required_capability)

        if capability is None:
            return self._deny(
                request,
                "Required capability is unknown.",
            )

        if request.requested_capability != tool.required_capability:
            return self._deny(
                request,
                "Requested capability does not match tool capability.",
            )

        if tool.required_capability not in agent.granted_capabilities:
            return self._deny(
                request,
                "Agent does not have the required capability.",
            )

        if not validate_parameters(tool, request.parameters):
            return self._deny(
                request,
                "Tool parameters failed schema validation.",
            )

        authorization = self._authorizer.authorize(
            SecurityRequest(
                request_id=request.request_id,
                identity=caller_identity,
                action_name=tool.name,
                approval_id=request.approval_id,
            )
        )

        if not authorization.allowed:
            return self._deny(
                request,
                f"Policy denied request: {authorization.reason}",
            )

        try:
            response = self._sandbox.execute(
                tool,
                request,
                self._transport,
            )
        except AgentTimeoutError:
            return self._error(
                request,
                AgentResponseStatus.TIMEOUT,
                "Agent execution timed out.",
            )
        except AgentDisconnectedError:
            return self._error(
                request,
                AgentResponseStatus.DISCONNECTED,
                "Agent disconnected.",
            )
        except Exception:
            return self._error(
                request,
                AgentResponseStatus.ERROR,
                "Agent execution failed closed.",
            )

        if (
            response.protocol_version != request.protocol_version
            or response.request_id != request.request_id
            or response.agent_id != request.agent_id
        ):
            return self._error(
                request,
                AgentResponseStatus.ERROR,
                "Agent response identity mismatch.",
            )

        self._record(
            request,
            AuthorizationDecision.ALLOW,
            response.status,
            "Authorized Agent execution completed.",
        )

        return response

    def _deny_malformed(self, request: object) -> AgentResponse:
        request_id = str(getattr(request, "request_id", "<invalid>"))
        agent_id = str(getattr(request, "agent_id", "<invalid>"))

        response = AgentResponse(
            protocol_version="unknown",
            request_id=request_id,
            agent_id=agent_id,
            status=AgentResponseStatus.DENIED,
            timestamp=self._clock(),
            error="Malformed Agent request.",
        )

        event = AgentAuditEvent(
            timestamp=self._clock(),
            request_id=request_id,
            agent_id=agent_id,
            action=str(getattr(request, "action", "<invalid>")),
            decision=AuthorizationDecision.DENY,
            result_status=AgentResponseStatus.DENIED,
            reason="Malformed Agent request.",
        )

        with suppress(Exception):
            self._audit.record(event)

        return response

    def _deny(
        self,
        request: AgentRequest,
        reason: str,
    ) -> AgentResponse:
        response = AgentResponse(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            agent_id=request.agent_id,
            status=AgentResponseStatus.DENIED,
            timestamp=self._clock(),
            error=reason,
        )

        self._record(
            request,
            AuthorizationDecision.DENY,
            AgentResponseStatus.DENIED,
            reason,
        )

        return response

    def _error(
        self,
        request: AgentRequest,
        status: AgentResponseStatus,
        reason: str,
    ) -> AgentResponse:
        response = AgentResponse(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            agent_id=request.agent_id,
            status=status,
            timestamp=self._clock(),
            error=reason,
        )

        self._record(
            request,
            AuthorizationDecision.DENY,
            status,
            reason,
        )

        return response

    def _record(
        self,
        request: AgentRequest,
        decision: AuthorizationDecision,
        status: AgentResponseStatus,
        reason: str,
    ) -> None:
        try:
            self._audit.record(
                AgentAuditEvent(
                    timestamp=self._clock(),
                    request_id=request.request_id,
                    agent_id=request.agent_id,
                    action=request.action,
                    decision=decision,
                    result_status=status,
                    reason=reason,
                )
            )
        except Exception:
            # Audit storage failure never upgrades a DENY into ALLOW.
            return
