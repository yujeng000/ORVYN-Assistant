"""Storage abstraction for persistent memory."""

from typing import Protocol

from memory.contracts import MemoryRecord


class MemoryStore(Protocol):
    def create(self, record: MemoryRecord) -> None:
        ...

    def get(self, memory_id: str) -> MemoryRecord | None:
        ...

    def update(self, record: MemoryRecord) -> None:
        ...

    def delete(self, memory_id: str) -> bool:
        ...

    def list_all(self) -> tuple[MemoryRecord, ...]:
        ...


class InMemoryMemoryStore:
    """Deterministic store for development and tests."""

    def __init__(self) -> None:
        self._records: dict[str, MemoryRecord] = {}

    def create(self, record: MemoryRecord) -> None:
        if record.memory_id in self._records:
            raise ValueError("memory_id already exists.")
        self._records[record.memory_id] = record

    def get(self, memory_id: str) -> MemoryRecord | None:
        return self._records.get(memory_id)

    def update(self, record: MemoryRecord) -> None:
        if record.memory_id not in self._records:
            raise KeyError("memory does not exist.")
        self._records[record.memory_id] = record

    def delete(self, memory_id: str) -> bool:
        return self._records.pop(memory_id, None) is not None

    def list_all(self) -> tuple[MemoryRecord, ...]:
        return tuple(self._records.values())
