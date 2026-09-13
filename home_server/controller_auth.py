"""Controller identity authentication contract used by PC Agents."""

from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Protocol

from home_server.contracts import RemoteToolRequest


class ControllerStatus(StrEnum):
    AUTHORIZED = "authorized"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class ControllerRecord:
    controller_id: str
    credential_id: str
    status: ControllerStatus

    def __post_init__(self) -> None:
        if not self.controller_id.strip():
            raise ValueError(
                "controller_id must not be empty."
            )

        if not self.credential_id.strip():
            raise ValueError(
                "credential_id must not be empty."
            )


class ControllerRegistry:
    def __init__(self) -> None:
        self._records: dict[str, ControllerRecord] = {}

    def register(self, record: ControllerRecord) -> None:
        if record.controller_id in self._records:
            raise ValueError(
                "controller already registered."
            )

        self._records[record.controller_id] = record

    def get(
        self,
        controller_id: str,
    ) -> ControllerRecord | None:
        return self._records.get(controller_id)

    def revoke(self, controller_id: str) -> None:
        record = self._require(controller_id)

        self._records[controller_id] = replace(
            record,
            status=ControllerStatus.REVOKED,
        )

    def _require(
        self,
        controller_id: str,
    ) -> ControllerRecord:
        record = self.get(controller_id)

        if record is None:
            raise KeyError("unknown controller.")

        return record


@dataclass(frozen=True, slots=True)
class ControllerAuthenticationResult:
    authenticated: bool
    controller_id: str | None
    reason: str


class ControllerAuthenticator(Protocol):
    def authenticate(
        self,
        request: RemoteToolRequest,
        record: ControllerRecord,
    ) -> ControllerAuthenticationResult:
        ...
