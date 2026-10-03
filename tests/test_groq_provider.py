"""Unit tests for the Groq adapter without real network calls."""

from collections.abc import Mapping
from typing import Any

import pytest

from interfaces.errors import ProviderResponseError
from interfaces.provider import AIMessage, AIRequest
from providers.groq.config import GroqConfig
from providers.groq.provider import GroqProvider


class FakeTransport:
    def __init__(self, response: dict[str, Any]) -> None:
        self.response = response
        self.url: str | None = None
        self.headers: dict[str, str] | None = None
        self.payload: dict[str, object] | None = None

    def post_json(
        self,
        *,
        url: str,
        headers: Mapping[str, str],
        payload: Mapping[str, object],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        self.url = url
        self.headers = dict(headers)
        self.payload = dict(payload)
        assert timeout_seconds > 0
        return self.response


def test_groq_adapter_maps_generic_request_and_response() -> None:
    credential = "unit-test-placeholder"
    transport = FakeTransport(
        {
            "model": "openai/gpt-oss-120b",
            "choices": [
                {
                    "message": {"content": "hello from provider"},
                    "finish_reason": "stop",
                }
            ],
        }
    )
    provider = GroqProvider(
        GroqConfig(api_key=credential),
        transport=transport,
    )

    response = provider.generate(
        AIRequest(
            messages=(AIMessage(role="user", content="hello"),),
            max_output_tokens=128,
        )
    )

    assert response.provider == "groq"
    assert response.content == "hello from provider"
    assert response.finish_reason == "stop"

    assert transport.url == "https://api.groq.com/openai/v1/chat/completions"
    assert transport.headers is not None
    assert transport.headers["Authorization"] == f"Bearer {credential}"
    assert transport.headers["Accept"] == "application/json"
    assert transport.headers["User-Agent"] == "ORVYN-Assistant/0.1"

    assert transport.payload is not None
    assert transport.payload["max_completion_tokens"] == 128


def test_groq_adapter_allows_request_model_override() -> None:
    transport = FakeTransport(
        {
            "choices": [
                {
                    "message": {"content": "ok"},
                    "finish_reason": "stop",
                }
            ]
        }
    )
    provider = GroqProvider(
        GroqConfig(api_key="unit-test-placeholder"),
        transport=transport,
    )

    provider.generate(
        AIRequest(
            messages=(AIMessage(role="user", content="hello"),),
            model="alternate-model",
        )
    )

    assert transport.payload is not None
    assert transport.payload["model"] == "alternate-model"


def test_groq_adapter_rejects_malformed_response() -> None:
    provider = GroqProvider(
        GroqConfig(api_key="unit-test-placeholder"),
        transport=FakeTransport({}),
    )

    with pytest.raises(ProviderResponseError):
        provider.generate(
            AIRequest(
                messages=(AIMessage(role="user", content="hello"),)
            )
        )
