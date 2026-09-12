"""Unit tests for the DeepSeek adapter without real network calls."""

from collections.abc import Mapping
from typing import Any

import pytest

from interfaces.errors import ProviderResponseError
from interfaces.provider import AIMessage, AIRequest
from providers.deepseek.config import DeepSeekConfig
from providers.deepseek.provider import DeepSeekProvider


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


def test_deepseek_adapter_maps_generic_request_and_response() -> None:
    credential = "unit-test-placeholder"
    transport = FakeTransport(
        {
            "model": "deepseek-v4-flash",
            "choices": [
                {
                    "message": {"content": "hello from provider"},
                    "finish_reason": "stop",
                }
            ],
        }
    )
    provider = DeepSeekProvider(
        DeepSeekConfig(api_key=credential),
        transport=transport,
    )

    response = provider.generate(
        AIRequest(
            messages=(AIMessage(role="user", content="hello"),),
            max_output_tokens=128,
        )
    )

    assert response.provider == "deepseek"
    assert response.content == "hello from provider"
    assert response.finish_reason == "stop"

    assert transport.url == "https://api.deepseek.com/chat/completions"
    assert transport.headers is not None
    assert transport.headers["Authorization"] == f"Bearer {credential}"

    assert transport.payload is not None
    assert transport.payload["max_tokens"] == 128


def test_deepseek_adapter_allows_request_model_override() -> None:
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
    provider = DeepSeekProvider(
        DeepSeekConfig(api_key="unit-test-placeholder"),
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


def test_deepseek_adapter_rejects_malformed_response() -> None:
    provider = DeepSeekProvider(
        DeepSeekConfig(api_key="unit-test-placeholder"),
        transport=FakeTransport({}),
    )

    with pytest.raises(ProviderResponseError):
        provider.generate(
            AIRequest(
                messages=(AIMessage(role="user", content="hello"),)
            )
        )
