"""Allowlisted browser URL execution tool."""

from typing import Protocol

from safe_tools.url_policy import (
    AllowlistBrowserUrlPolicy,
    BrowserUrlPolicy,
)
from tool_runtime.contracts import ToolValue
from tool_runtime.execution import ToolInputValidationError


class BrowserOpenBackend(Protocol):
    def open(self, url: str) -> bool:
        ...


class ValidationOnlyBrowserBackend:
    """Validation-only backend; never touches the host desktop."""

    def open(self, url: str) -> bool:
        return False


BrowserToolConfig = AllowlistBrowserUrlPolicy


class BrowserUrlOpenTool:
    def __init__(
        self,
        *,
        config: BrowserUrlPolicy,
        backend: BrowserOpenBackend,
    ) -> None:
        self._policy = config
        self._backend = backend

    def execute(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        raw_url = self._string_input(
            inputs,
            "url",
        )
        url = self._policy.authorize(raw_url)
        opened = self._backend.open(url)

        return (
            ToolValue(
                name="url",
                value=url,
            ),
            ToolValue(
                name="opened",
                value=opened,
            ),
            ToolValue(
                name="mode",
                value=(
                    "real"
                    if opened
                    else "validation_only"
                ),
            ),
        )

    @staticmethod
    def _string_input(
        inputs: tuple[ToolValue, ...],
        name: str,
    ) -> str:
        for item in inputs:
            if item.name == name:
                if isinstance(item.value, str):
                    return item.value

                break

        raise ToolInputValidationError(
            "Required string input is invalid."
        )
