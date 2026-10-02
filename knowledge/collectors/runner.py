"""Runtime resource controller for PHASE 15 collectors."""

from collections.abc import Callable
from datetime import UTC, datetime

from knowledge.contracts.collection import (
    CollectionRequest,
    CollectionResult,
    CollectionStatus,
    Collector,
)
from knowledge.policy.limits import KnowledgeResourceLimits


def _utc_now() -> datetime:
    return datetime.now(UTC)


class BoundedCollectorRunner:
    """Enforce bounded collection without granting collector authority."""

    def __init__(
        self,
        *,
        collector: Collector,
        limits: KnowledgeResourceLimits,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._collector = collector
        self._limits = limits
        self._clock = clock
        self._active_collectors = 0

    @property
    def active_collectors(self) -> int:
        return self._active_collectors

    def collect(
        self,
        request: CollectionRequest,
        *,
        now: datetime,
    ) -> CollectionResult:
        if now.tzinfo is None:
            raise ValueError(
                "collector runner clock must be timezone-aware."
            )

        if (
            request.requested_items
            > self._limits.max_items_per_batch
        ):
            return CollectionResult(
                status=CollectionStatus.RESOURCE_LIMIT,
                items=(),
                error="Requested item count exceeds runtime limit.",
            )

        if (
            self._active_collectors
            >= self._limits.max_concurrent_collectors
        ):
            return CollectionResult(
                status=CollectionStatus.RESOURCE_LIMIT,
                items=(),
                error="Collector concurrency limit reached.",
            )

        self._active_collectors += 1

        try:
            attempts = self._limits.retry_limit + 1
            last_result: CollectionResult | None = None

            for _ in range(attempts):
                started_at = self._clock()

                result = self._collector.collect(
                    request,
                    now=now,
                )

                completed_at = self._clock()

                elapsed = (
                    completed_at - started_at
                ).total_seconds()

                if elapsed > self._limits.timeout_seconds:
                    return CollectionResult(
                        status=CollectionStatus.FAILED,
                        items=(),
                        error="Collector runtime timeout exceeded.",
                    )

                if result.status is CollectionStatus.SUCCESS:
                    memory_chars = sum(
                        len(item.content)
                        for item in result.items
                    )

                    if (
                        memory_chars
                        > self._limits.max_in_memory_chars
                    ):
                        return CollectionResult(
                            status=CollectionStatus.RESOURCE_LIMIT,
                            items=(),
                            error="Collector in-memory budget exceeded.",
                        )

                    return result

                last_result = result

                if result.status is not CollectionStatus.FAILED:
                    return result

            if last_result is None:
                return CollectionResult(
                    status=CollectionStatus.FAILED,
                    items=(),
                    error="Collector produced no result.",
                )

            return last_result
        finally:
            self._active_collectors -= 1
