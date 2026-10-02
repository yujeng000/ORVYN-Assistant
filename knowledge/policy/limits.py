"""Conservative resource limits for the knowledge pipeline."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class KnowledgeResourceLimits:
    max_content_chars: int = 32_768
    max_items_per_batch: int = 16
    max_concurrent_collectors: int = 2
    max_in_memory_chars: int = 262_144
    timeout_seconds: float = 30.0
    retry_limit: int = 2

    def __post_init__(self) -> None:
        if self.max_content_chars <= 0:
            raise ValueError("max_content_chars must be positive.")

        if self.max_items_per_batch <= 0:
            raise ValueError("max_items_per_batch must be positive.")

        if self.max_concurrent_collectors <= 0:
            raise ValueError("max_concurrent_collectors must be positive.")

        if self.max_in_memory_chars <= 0:
            raise ValueError(
                "max_in_memory_chars must be positive."
            )

        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive.")

        if self.retry_limit < 0:
            raise ValueError("retry_limit must not be negative.")
