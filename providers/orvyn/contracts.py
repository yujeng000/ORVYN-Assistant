"""Typed ORVYN-0.1 model-runtime contracts."""

import re
from dataclasses import dataclass
from typing import Protocol

from interfaces.provider import AIMessage

ORVYN_PROVIDER_ID = "orvyn"
ORVYN_MODEL_ID = "orvyn-0.1"
ORVYN_DISPLAY_NAME = "ORVYN-0.1"

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class ORVYNModelIdentity:
    """Immutable identity of one production-bound ORVYN model artifact."""

    model_id: str
    version: int
    artifact_reference: str
    artifact_hash: str
    base_model_reference: str

    def __post_init__(self) -> None:
        for name, value in (
            ("model_id", self.model_id),
            ("artifact_reference", self.artifact_reference),
            ("base_model_reference", self.base_model_reference),
        ):
            if not value or value != value.strip():
                raise ValueError(
                    f"{name} must be a normalized non-empty string."
                )

        if self.model_id != ORVYN_MODEL_ID:
            raise ValueError(
                "ORVYN model identity must use the official model_id."
            )

        if self.version <= 0:
            raise ValueError(
                "ORVYN model version must be positive."
            )

        if not _SHA256_PATTERN.fullmatch(
            self.artifact_hash
        ):
            raise ValueError(
                "ORVYN artifact_hash must be SHA-256."
            )


@dataclass(frozen=True, slots=True)
class ORVYNInferenceRequest:
    """Runtime request below the provider-neutral AIProvider boundary."""

    messages: tuple[AIMessage, ...]
    model: ORVYNModelIdentity
    max_output_tokens: int | None = None

    def __post_init__(self) -> None:
        if not self.messages:
            raise ValueError(
                "ORVYN inference requires at least one message."
            )

        if (
            self.max_output_tokens is not None
            and self.max_output_tokens <= 0
        ):
            raise ValueError(
                "max_output_tokens must be positive."
            )


@dataclass(frozen=True, slots=True)
class ORVYNInferenceResult:
    """Untrusted runtime output validated again by the provider."""

    model_id: str
    model_version: int
    content: str
    finish_reason: str | None = None

    def __post_init__(self) -> None:
        if self.model_id != ORVYN_MODEL_ID:
            raise ValueError(
                "runtime returned unexpected ORVYN model identity."
            )

        if self.model_version <= 0:
            raise ValueError(
                "runtime model version must be positive."
            )

        if not self.content.strip():
            raise ValueError(
                "runtime output must not be empty."
            )

        if self.finish_reason is not None and (
            not self.finish_reason
            or self.finish_reason != self.finish_reason.strip()
        ):
            raise ValueError(
                "finish_reason must be normalized."
            )


class ORVYNModelRuntime(Protocol):
    """Inference extension point. No implementation is trusted implicitly."""

    @property
    def runtime_id(self) -> str:
        ...

    def generate(
        self,
        request: ORVYNInferenceRequest,
    ) -> ORVYNInferenceResult:
        ...


class ORVYNModelResolver(Protocol):
    """Resolve only an explicitly production-bound ORVYN model."""

    def resolve(
        self,
        model_id: str = ORVYN_MODEL_ID,
    ) -> ORVYNModelIdentity | None:
        ...
