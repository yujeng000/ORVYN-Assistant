"""Tests for the provider-neutral AI contract."""

import pytest

from interfaces.provider import AIMessage, AIProvider, AIRequest, AIResponse


class DummyProvider:
    @property
    def name(self) -> str:
        return "dummy"

    def generate(self, request: AIRequest) -> AIResponse:
        return AIResponse(
            provider=self.name,
            model=request.model or "dummy-model",
            content="dummy-response",
        )


def test_provider_protocol_accepts_compatible_provider() -> None:
    provider = DummyProvider()

    assert isinstance(provider, AIProvider)


def test_request_rejects_empty_messages() -> None:
    with pytest.raises(ValueError):
        AIRequest(messages=())


def test_message_rejects_blank_content() -> None:
    with pytest.raises(ValueError):
        AIMessage(role="user", content="   ")


def test_request_rejects_invalid_max_output_tokens() -> None:
    message = AIMessage(role="user", content="hello")

    with pytest.raises(ValueError):
        AIRequest(messages=(message,), max_output_tokens=0)
