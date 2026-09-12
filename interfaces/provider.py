"""Provider-agnostic AI contract for ORVYN-Assistant."""

from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable

MessageRole = Literal["system", "user", "assistant"]


@dataclass(frozen=True, slots=True)
class AIMessage:
    """A provider-neutral text message."""

    role: MessageRole
    content: str

    def __post_init__(self) -> None:
        if not self.content.strip():
            raise ValueError("AI message content must not be empty.")


@dataclass(frozen=True, slots=True)
class AIRequest:
    """A provider-neutral generation request."""

    messages: tuple[AIMessage, ...]
    model: str | None = None
    max_output_tokens: int | None = None

    def __post_init__(self) -> None:
        if not self.messages:
            raise ValueError("AI request must contain at least one message.")

        if self.model is not None and not self.model.strip():
            raise ValueError("AI request model must not be empty.")

        if self.max_output_tokens is not None and self.max_output_tokens <= 0:
            raise ValueError("max_output_tokens must be greater than zero.")


@dataclass(frozen=True, slots=True)
class AIResponse:
    """A provider-neutral generation response."""

    provider: str
    model: str
    content: str
    finish_reason: str | None = None


@runtime_checkable
class AIProvider(Protocol):
    """Contract implemented by every ORVYN AI provider adapter."""

    @property
    def name(self) -> str:
        """Return the stable provider identifier."""
        ...

    def generate(self, request: AIRequest) -> AIResponse:
        """Generate a response for a provider-neutral request."""
        ...
