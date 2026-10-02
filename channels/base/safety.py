"""Secret-safe outbound remote-channel filtering."""

from memory.contracts import MemoryPayload
from memory.safety import (
    BasicMemorySecretDetector,
    MemorySecretDetector,
)


class ChannelOutputRejected(RuntimeError):
    pass


class ChannelOutputFilter:
    def __init__(
        self,
        detector: MemorySecretDetector | None = None,
    ) -> None:
        self._detector = (
            detector
            or BasicMemorySecretDetector()
        )

    def validate(
        self,
        text: str,
    ) -> str:
        if not text.strip():
            raise ChannelOutputRejected(
                "empty outbound channel message."
            )

        payload = MemoryPayload(
            content=text,
        )

        if self._detector.contains_secret(payload):
            raise ChannelOutputRejected(
                "secret-bearing outbound message blocked."
            )

        return text
