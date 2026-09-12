"""Bounded context construction for AI provider requests."""

from dataclasses import dataclass

from interfaces.security import RequestIdentity, SecurityRequest
from memory.contracts import MemoryFilter, TemporaryContext
from memory.policy import MEMORY_CONTEXT_BUILD
from memory.service import MemoryOperationStatus, MemoryService
from security.authorizer import SecurityAuthorizer


@dataclass(frozen=True, slots=True)
class BuiltContext:
    text: str
    memory_ids: tuple[str, ...]
    truncated: bool


class ContextBuilder:
    def __init__(
        self,
        *,
        memory_service: MemoryService,
        authorizer: SecurityAuthorizer,
        max_chars: int,
        max_memories: int = 8,
    ) -> None:
        if max_chars <= 0:
            raise ValueError("max_chars must be greater than zero.")
        if max_memories <= 0:
            raise ValueError("max_memories must be greater than zero.")

        self._memory_service = memory_service
        self._authorizer = authorizer
        self._max_chars = max_chars
        self._max_memories = max_memories

    def build(
        self,
        *,
        request_id: str,
        identity: RequestIdentity,
        query: str,
        temporary_context: tuple[TemporaryContext, ...] = (),
        query_filter: MemoryFilter | None = None,
    ) -> BuiltContext:
        authorization = self._authorizer.authorize(
            SecurityRequest(
                request_id=request_id,
                identity=identity,
                action_name=MEMORY_CONTEXT_BUILD,
            )
        )

        if not authorization.allowed:
            return BuiltContext(
                text="",
                memory_ids=(),
                truncated=False,
            )

        effective_filter = query_filter or MemoryFilter()

        result = self._memory_service.relevant_retrieve(
            request_id=request_id,
            identity=identity,
            query=query,
            query_filter=effective_filter,
            max_results=self._max_memories,
        )

        if result.status is not MemoryOperationStatus.SUCCESS:
            return BuiltContext(
                text="",
                memory_ids=(),
                truncated=False,
            )

        parts: list[str] = []
        memory_ids: list[str] = []
        remaining = self._max_chars
        truncated = False

        for temporary in temporary_context:
            candidate = temporary.content

            if len(candidate) > remaining:
                if remaining > 0:
                    parts.append(candidate[:remaining])
                truncated = True
                remaining = 0
                break

            parts.append(candidate)
            remaining -= len(candidate)

        if remaining > 0:
            for record in result.records:
                candidate = (
                    record.payload.content
                    or record.payload.reference
                    or ""
                )

                if not candidate:
                    continue

                if len(candidate) > remaining:
                    if remaining > 0:
                        parts.append(candidate[:remaining])
                    truncated = True
                    break

                parts.append(candidate)
                memory_ids.append(record.memory_id)
                remaining -= len(candidate)

        return BuiltContext(
            text="\n".join(parts),
            memory_ids=tuple(memory_ids),
            truncated=truncated,
        )
