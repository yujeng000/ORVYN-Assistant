"""Exact, filtered, and relevance-oriented memory retrieval."""

import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol

from memory.contracts import MemoryFilter, MemoryRecord
from memory.store import MemoryStore


def _utc_now() -> datetime:
    return datetime.now(UTC)


class MemoryRetriever(Protocol):
    def exact(self, memory_id: str) -> MemoryRecord | None:
        ...

    def filtered(self, query_filter: MemoryFilter) -> tuple[MemoryRecord, ...]:
        ...

    def relevant(
        self,
        query: str,
        *,
        query_filter: MemoryFilter,
        max_results: int,
    ) -> tuple[MemoryRecord, ...]:
        ...


class DefaultMemoryRetriever:
    """Simple deterministic retriever.

    This is intentionally not tied to embeddings or any external database.
    """

    def __init__(
        self,
        store: MemoryStore,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._store = store
        self._clock = clock

    def exact(self, memory_id: str) -> MemoryRecord | None:
        record = self._store.get(memory_id)

        if record is None or self._expired(record):
            return None

        return record

    def filtered(self, query_filter: MemoryFilter) -> tuple[MemoryRecord, ...]:
        results: list[MemoryRecord] = []

        for record in self._store.list_all():
            if self._expired(record):
                continue
            if (
                query_filter.category is not None
                and record.category != query_filter.category
            ):
                continue
            if (
                query_filter.source is not None
                and record.source != query_filter.source
            ):
                continue
            if (
                query_filter.status is not None
                and record.status is not query_filter.status
            ):
                continue
            if (
                query_filter.sensitivity is not None
                and record.sensitivity is not query_filter.sensitivity
            ):
                continue

            results.append(record)

        return tuple(results)

    def relevant(
        self,
        query: str,
        *,
        query_filter: MemoryFilter,
        max_results: int,
    ) -> tuple[MemoryRecord, ...]:
        if max_results <= 0:
            return ()

        query_terms = self._terms(query)

        if not query_terms:
            return ()

        scored: list[tuple[int, MemoryRecord]] = []

        for record in self.filtered(query_filter):
            searchable = " ".join(
                part
                for part in (
                    record.category.value,
                    record.source,
                    record.payload.content,
                    record.payload.reference,
                )
                if part is not None
            )

            overlap = len(query_terms & self._terms(searchable))

            if overlap > 0:
                scored.append((overlap, record))

        scored.sort(
            key=lambda item: (
                -item[0],
                item[1].updated_at,
                item[1].memory_id,
            )
        )

        return tuple(record for _, record in scored[:max_results])

    def _expired(self, record: MemoryRecord) -> bool:
        expires_at = record.retention.expires_at
        return expires_at is not None and expires_at <= self._clock()

    @staticmethod
    def _terms(value: str) -> set[str]:
        return {
            term
            for term in re.findall(r"[a-z0-9_.-]+", value.lower())
            if len(term) >= 2
        }
