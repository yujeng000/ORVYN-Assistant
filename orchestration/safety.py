"""Secret-safety adapter for PHASE 13 orchestration."""

from interfaces.orchestration import OrchestrationTask
from memory.contracts import MemoryPayload
from memory.safety import MemorySecretDetector


class OrchestrationSecretError(RuntimeError):
    """Raised when secret-bearing content reaches orchestration."""


class OrchestrationSecretGuard:
    """Reuse the PHASE 5 secret detector for provider-bound content."""

    def __init__(
        self,
        detector: MemorySecretDetector,
    ) -> None:
        self._detector = detector

    def validate_task(
        self,
        task: OrchestrationTask,
    ) -> None:
        candidates = [
            task.objective,
            *(message.content for message in task.input),
            *task.constraints,
        ]

        for candidate in candidates:
            payload = MemoryPayload(
                content=candidate,
            )

            if self._detector.contains_secret(payload):
                raise OrchestrationSecretError(
                    "Secret-bearing task content is forbidden."
                )

    def validate_output(
        self,
        output: str,
    ) -> None:
        payload = MemoryPayload(
            content=output,
        )

        if self._detector.contains_secret(payload):
            raise OrchestrationSecretError(
                "Secret-bearing provider output is forbidden."
            )
