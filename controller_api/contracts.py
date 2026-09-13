"""Typed controller API contracts."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

type ApiScalar = str | int | float | bool | None


class ApiStatus(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    ERROR = "error"
    RATE_LIMITED = "rate_limited"


class ApiErrorCode(StrEnum):
    INVALID_REQUEST = "INVALID_REQUEST"
    AUTHENTICATION_FAILED = "AUTHENTICATION_FAILED"
    AUTHORIZATION_DENIED = "AUTHORIZATION_DENIED"
    POLICY_DENIED = "POLICY_DENIED"
    RATE_LIMITED = "RATE_LIMITED"
    TOOL_NOT_FOUND = "TOOL_NOT_FOUND"
    INTERNAL_ERROR = "INTERNAL_ERROR"


@dataclass(frozen=True, slots=True)
class ApiParameter:
    name: str
    value: ApiScalar

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("API parameter name must not be empty.")


@dataclass(frozen=True, slots=True)
class ApiPayload:
    parameters: tuple[ApiParameter, ...] = ()

    def __post_init__(self) -> None:
        names = [parameter.name for parameter in self.parameters]

        if len(names) != len(set(names)):
            raise ValueError("duplicate API parameter names are not allowed.")


@dataclass(frozen=True, slots=True)
class ApiRequest:
    protocol_version: str
    request_id: str
    client_id: str
    session_id: str
    timestamp: datetime
    action: str
    payload: ApiPayload = ApiPayload()

    def __post_init__(self) -> None:
        for name, value in (
            ("protocol_version", self.protocol_version),
            ("request_id", self.request_id),
            ("client_id", self.client_id),
            ("session_id", self.session_id),
            ("action", self.action),
        ):
            if not value.strip():
                raise ValueError(f"{name} must not be empty.")

        if self.timestamp.tzinfo is None:
            raise ValueError("API timestamp must be timezone-aware.")


@dataclass(frozen=True, slots=True)
class ApiResponse:
    protocol_version: str
    request_id: str
    status: ApiStatus
    timestamp: datetime
    result: tuple[ApiParameter, ...] = ()
    error_code: ApiErrorCode | None = None
    error_message: str | None = None
