"""Session-scoped temporary conversation context.

This store is deliberately separate from the persistent PHASE 5 MemoryStore.
"""

from collections import deque
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from interfaces.master_ai import MasterAIRequest
from memory.contracts import MemoryPayload
from memory.safety import (
    BasicMemorySecretDetector,
    MemorySecretDetector,
)


class ConversationRole(StrEnum):
    USER = "user"
    ASSISTANT = "assistant"


@dataclass(frozen=True, slots=True)
class ConversationTurn:
    role: ConversationRole
    text: str
    timestamp: datetime

    def __post_init__(self) -> None:
        if not self.text.strip():
            raise ValueError(
                "conversation turn must not be empty."
            )

        if self.timestamp.tzinfo is None:
            raise ValueError(
                "conversation timestamp must be timezone-aware."
            )


@dataclass(frozen=True, slots=True)
class ConversationContext:
    text: str
    turn_count: int
    truncated: bool


class ConversationContextStore:
    """Bounded by controller + channel + conversation + session."""

    def __init__(
        self,
        *,
        max_turns: int,
        max_chars: int,
        detector: MemorySecretDetector | None = None,
    ) -> None:
        if max_turns <= 0:
            raise ValueError(
                "max_turns must be positive."
            )

        if max_chars <= 0:
            raise ValueError(
                "max_chars must be positive."
            )

        self._max_turns = max_turns
        self._max_chars = max_chars
        self._detector = (
            detector
            or BasicMemorySecretDetector()
        )

        self._turns: dict[
            tuple[str, str, str, str],
            deque[ConversationTurn],
        ] = {}

    def build(
        self,
        request: MasterAIRequest,
    ) -> ConversationContext:
        key = self._key(request)

        if key is None:
            return ConversationContext(
                text="",
                turn_count=0,
                truncated=False,
            )

        turns = tuple(
            self._turns.get(
                key,
                (),
            )
        )

        if not turns:
            return ConversationContext(
                text="",
                turn_count=0,
                truncated=False,
            )

        lines = tuple(
            f"{turn.role.value}: {turn.text}"
            for turn in turns
        )

        candidate = "\n".join(lines)

        if len(candidate) <= self._max_chars:
            return ConversationContext(
                text=candidate,
                turn_count=len(turns),
                truncated=False,
            )

        return ConversationContext(
            text=candidate[-self._max_chars:],
            turn_count=len(turns),
            truncated=True,
        )

    def record_exchange(
        self,
        *,
        request: MasterAIRequest,
        response_text: str,
        timestamp: datetime,
    ) -> None:
        key = self._key(request)

        if key is None:
            return

        self._validate_safe(request.text)
        self._validate_safe(response_text)

        bucket = self._turns.setdefault(
            key,
            deque(),
        )

        bucket.append(
            ConversationTurn(
                role=ConversationRole.USER,
                text=request.text,
                timestamp=request.created_at,
            )
        )

        bucket.append(
            ConversationTurn(
                role=ConversationRole.ASSISTANT,
                text=response_text,
                timestamp=timestamp,
            )
        )

        while len(bucket) > self._max_turns:
            bucket.popleft()

    def clear_session(
        self,
        *,
        controller_id: str,
        source_channel: str,
        session_id: str,
    ) -> int:
        keys = tuple(
            key
            for key in self._turns
            if (
                key[0] == controller_id
                and key[1] == source_channel
                and key[3] == session_id
            )
        )

        for key in keys:
            self._turns.pop(key, None)

        return len(keys)

    def _validate_safe(
        self,
        text: str,
    ) -> None:
        payload = MemoryPayload(
            content=text,
        )

        if self._detector.contains_secret(payload):
            raise ValueError(
                "secret-bearing conversation context is forbidden."
            )

    @staticmethod
    def _key(
        request: MasterAIRequest,
    ) -> tuple[str, str, str, str] | None:
        if (
            request.session_id is None
            or request.source_channel is None
        ):
            return None

        return (
            request.controller_id,
            request.source_channel,
            request.conversation_id,
            request.session_id,
        )
