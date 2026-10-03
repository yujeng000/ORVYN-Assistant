"""Official ORVYN-0.1 provider adapter.

This module does not implement a model itself. It binds the existing
AIProvider interface to an injected ORVYN inference runtime and an
explicit PHASE 15 production model record.
"""

from interfaces.errors import AIProviderError
from interfaces.provider import (
    AIProvider,
    AIRequest,
    AIResponse,
)
from providers.orvyn.contracts import (
    ORVYN_MODEL_ID,
    ORVYN_PROVIDER_ID,
    ORVYNInferenceRequest,
    ORVYNModelResolver,
    ORVYNModelRuntime,
)


class ORVYNProviderError(AIProviderError):
    pass


class ORVYNProvider(AIProvider):
    """Provider facade for a verified production-bound ORVYN model identity."""

    def __init__(
        self,
        *,
        resolver: ORVYNModelResolver,
        runtime: ORVYNModelRuntime,
    ) -> None:
        self._resolver = resolver
        self._runtime = runtime

    @property
    def name(self) -> str:
        return ORVYN_PROVIDER_ID

    def generate(
        self,
        request: AIRequest,
    ) -> AIResponse:
        requested_model = (
            ORVYN_MODEL_ID
            if request.model is None
            else request.model
        )

        if requested_model != ORVYN_MODEL_ID:
            raise ORVYNProviderError(
                "ORVYN provider does not serve the requested model."
            )

        model = self._resolver.resolve(
            requested_model
        )

        if model is None:
            raise ORVYNProviderError(
                "No verified production ORVYN-0.1 model is available."
            )

        result = self._runtime.generate(
            ORVYNInferenceRequest(
                messages=request.messages,
                model=model,
                max_output_tokens=request.max_output_tokens,
            )
        )

        if (
            result.model_id != model.model_id
            or result.model_version != model.version
        ):
            raise ORVYNProviderError(
                "ORVYN runtime result does not match bound production model."
            )

        return AIResponse(
            provider=ORVYN_PROVIDER_ID,
            model=(
                f"{result.model_id}@"
                f"{result.model_version}"
            ),
            content=result.content,
            finish_reason=result.finish_reason,
        )
