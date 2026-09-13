"""Allowlisted application launch request tool."""

from dataclasses import dataclass
from typing import Protocol

from tool_runtime.contracts import ToolValue
from tool_runtime.execution import ToolInputValidationError


class ApplicationLaunchBackend(Protocol):
    def launch(self, application_id: str) -> bool:
        ...


class ValidationOnlyApplicationBackend:
    """PHASE 8 backend: never launches a host process."""

    def launch(self, application_id: str) -> bool:
        return False


@dataclass(frozen=True, slots=True)
class ApplicationToolConfig:
    allowed_application_ids: frozenset[str]

    def __post_init__(self) -> None:
        if not self.allowed_application_ids:
            raise ValueError(
                "application allowlist must not be empty."
            )


class ApplicationLaunchTool:
    def __init__(
        self,
        *,
        config: ApplicationToolConfig,
        backend: ApplicationLaunchBackend,
    ) -> None:
        self._backend = backend
        self._allowed = frozenset(
            application_id.lower()
            for application_id
            in config.allowed_application_ids
        )

    def execute(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        application_id = self._application_id(inputs)
        launched = self._backend.launch(application_id)

        return (
            ToolValue(
                name="application_id",
                value=application_id,
            ),
            ToolValue(
                name="launched",
                value=launched,
            ),
            ToolValue(
                name="mode",
                value=(
                    "real"
                    if launched
                    else "validation_only"
                ),
            ),
        )

    def _application_id(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> str:
        value: object = None

        for item in inputs:
            if item.name == "application_id":
                value = item.value
                break

        if not isinstance(value, str):
            raise ToolInputValidationError(
                "application_id must be a string."
            )

        normalized = value.strip().lower()

        if value != normalized:
            raise ToolInputValidationError(
                "application_id is malformed."
            )

        forbidden = (
            "/",
            "\\",
            " ",
            ";",
            "|",
            "&",
            "`",
            "$",
            "(",
            ")",
        )

        if any(token in normalized for token in forbidden):
            raise ToolInputValidationError(
                "application_id contains forbidden content."
            )

        if normalized not in self._allowed:
            raise ToolInputValidationError(
                "application_id is not allowlisted."
            )

        return normalized
