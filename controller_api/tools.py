"""Explicit API-to-tool dispatch boundary."""

from dataclasses import dataclass
from typing import Protocol

from controller_api.contracts import ApiParameter, ApiPayload
from interfaces.security import RequestIdentity


@dataclass(frozen=True, slots=True)
class ApiToolContext:
    """Trusted context created only after API authentication."""

    request_id: str
    client_id: str
    session_id: str
    identity: RequestIdentity

    def __post_init__(self) -> None:
        for name, value in (
            ("request_id", self.request_id),
            ("client_id", self.client_id),
            ("session_id", self.session_id),
        ):
            if not value.strip():
                raise ValueError(f"{name} must not be empty.")


class ApiToolHandler(Protocol):
    """Legacy payload-only handler used by existing phases."""

    def execute(
        self,
        payload: ApiPayload,
    ) -> tuple[ApiParameter, ...]:
        ...


class ContextualApiToolHandler(Protocol):
    """Handler that requires authenticated API context."""

    def execute(
        self,
        payload: ApiPayload,
        *,
        context: ApiToolContext,
    ) -> tuple[ApiParameter, ...]:
        ...


@dataclass(frozen=True, slots=True)
class ApiToolDefinition:
    action: str
    handler: ApiToolHandler | None = None
    contextual_handler: ContextualApiToolHandler | None = None

    def __post_init__(self) -> None:
        if not self.action.strip():
            raise ValueError("tool action must not be empty.")

        configured = sum(
            item is not None
            for item in (
                self.handler,
                self.contextual_handler,
            )
        )

        if configured != 1:
            raise ValueError(
                "exactly one API tool handler must be configured."
            )

    def execute(
        self,
        payload: ApiPayload,
        *,
        context: ApiToolContext,
    ) -> tuple[ApiParameter, ...]:
        if self.contextual_handler is not None:
            return self.contextual_handler.execute(
                payload,
                context=context,
            )

        if self.handler is None:
            raise RuntimeError("API tool handler unavailable.")

        return self.handler.execute(payload)


class ApiToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ApiToolDefinition] = {}

    def register(self, tool: ApiToolDefinition) -> None:
        if tool.action in self._tools:
            raise ValueError("API tool already registered.")

        self._tools[tool.action] = tool

    def get(self, action: str) -> ApiToolDefinition | None:
        return self._tools.get(action)
