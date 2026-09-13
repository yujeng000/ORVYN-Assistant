"""Deterministic PHASE 9 authentication helpers for tests only."""

from agents.authentication import (
    AgentAuthenticationResult,
)
from agents.identity import AgentRecord
from home_server.contracts import RemoteToolRequest
from home_server.controller_auth import (
    ControllerAuthenticationResult,
    ControllerRecord,
)
from interfaces.agent import AgentRequest


class StaticControllerAuthenticator:
    def __init__(
        self,
        *,
        credential_id: str,
        assertion_prefix: str,
    ) -> None:
        self._credential_id = credential_id
        self._assertion_prefix = assertion_prefix

    def authenticate(
        self,
        request: RemoteToolRequest,
        record: ControllerRecord,
    ) -> ControllerAuthenticationResult:
        metadata = request.controller_authentication

        authenticated = (
            metadata.scheme == "test"
            and record.credential_id == self._credential_id
            and metadata.credential_id
            == self._credential_id
            and metadata.assertion_id.startswith(
                self._assertion_prefix
            )
        )

        return ControllerAuthenticationResult(
            authenticated=authenticated,
            controller_id=(
                request.controller_id
                if authenticated
                else None
            ),
            reason=(
                "Authenticated."
                if authenticated
                else "Authentication denied."
            ),
        )


class StaticAgentAuthenticator:
    def authenticate(
        self,
        request: AgentRequest,
        record: AgentRecord,
    ) -> AgentAuthenticationResult:
        authenticated = (
            request.authentication.credential_id
            == record.credential_id
        )

        return AgentAuthenticationResult(
            authenticated=authenticated,
            agent_id=(
                request.agent_id
                if authenticated
                else None
            ),
            reason=(
                "Authenticated."
                if authenticated
                else "Authentication denied."
            ),
        )
