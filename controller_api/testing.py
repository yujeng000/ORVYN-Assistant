"""Deterministic internal test components for PHASE 6."""

from controller_api.auth import (
    AuthenticationResult,
    ClientCredential,
    ClientRecord,
)
from controller_api.contracts import ApiParameter, ApiPayload


class StaticTestAuthenticator:
    def __init__(self, expected_proof: str) -> None:
        self._expected_proof = expected_proof

    def authenticate(
        self,
        client: ClientRecord,
        credential: ClientCredential,
    ) -> AuthenticationResult:
        if credential.proof != self._expected_proof:
            return AuthenticationResult(
                False,
                "Invalid test credential.",
            )

        return AuthenticationResult(
            True,
            "Test credential accepted.",
        )


class StatusTestTool:
    def execute(
        self,
        payload: ApiPayload,
    ) -> tuple[ApiParameter, ...]:
        return (
            ApiParameter(
                name="status",
                value="ok",
            ),
        )


class FailingTestTool:
    def execute(
        self,
        payload: ApiPayload,
    ) -> tuple[ApiParameter, ...]:
        raise RuntimeError("intentional internal test failure")
