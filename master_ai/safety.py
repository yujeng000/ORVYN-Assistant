"""Secret safety boundary for Master AI requests."""

from interfaces.master_ai import MasterAIRequest
from memory.contracts import MemoryPayload
from memory.safety import (
    BasicMemorySecretDetector,
    MemorySecretDetector,
)


class MasterAISecretError(RuntimeError):
    pass


class MasterAIRequestGuard:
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
        request: MasterAIRequest,
    ) -> None:
        payload = MemoryPayload(
            content=request.text,
        )

        if self._detector.contains_secret(payload):
            raise MasterAISecretError(
                "Secret-bearing Master AI input is forbidden."
            )
