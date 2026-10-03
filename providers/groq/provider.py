"""Groq implementation of the provider-neutral AI contract."""

from typing import Any, cast

from interfaces.errors import ProviderResponseError
from interfaces.provider import AIProvider, AIRequest, AIResponse
from providers.groq.config import GroqConfig
from providers.groq.transport import JsonTransport, StdlibJsonTransport


class GroqProvider(AIProvider):
    """Removable Groq adapter."""

    def __init__(
        self,
        config: GroqConfig,
        transport: JsonTransport | None = None,
    ) -> None:
        self._config = config
        self._transport = transport or StdlibJsonTransport()

    @property
    def name(self) -> str:
        return "groq"

    def generate(self, request: AIRequest) -> AIResponse:
        model = request.model or self._config.model

        payload: dict[str, object] = {
            "model": model,
            "messages": [
                {"role": message.role, "content": message.content}
                for message in request.messages
            ],
            "stream": False,
        }

        if request.max_output_tokens is not None:
            payload["max_completion_tokens"] = request.max_output_tokens

        response = self._transport.post_json(
            url=f"{self._config.base_url.rstrip('/')}/chat/completions",
            headers={
                "Authorization": f"Bearer {self._config.api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "ORVYN-Assistant/0.1",
            },
            payload=payload,
            timeout_seconds=self._config.timeout_seconds,
        )

        choices = response.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ProviderResponseError(
                "Provider response does not contain a valid choices list."
            )

        first_choice_raw: Any = choices[0]
        if not isinstance(first_choice_raw, dict):
            raise ProviderResponseError(
                "Provider response contains an invalid choice."
            )
        first_choice = cast(dict[str, Any], first_choice_raw)

        message_raw: Any = first_choice.get("message")
        if not isinstance(message_raw, dict):
            raise ProviderResponseError(
                "Provider response does not contain a valid message."
            )
        message = cast(dict[str, Any], message_raw)

        content = message.get("content")
        if not isinstance(content, str):
            raise ProviderResponseError(
                "Provider response does not contain text content."
            )

        response_model = response.get("model")
        if not isinstance(response_model, str) or not response_model:
            response_model = model

        finish_reason = first_choice.get("finish_reason")
        if finish_reason is not None and not isinstance(finish_reason, str):
            finish_reason = None

        return AIResponse(
            provider=self.name,
            model=response_model,
            content=content,
            finish_reason=finish_reason,
        )
