"""Minimal read-only ORVYN runtime information tool."""

import os
import platform
from importlib.metadata import PackageNotFoundError, version

from tool_runtime.contracts import ToolValue


class SystemInformationTool:
    def execute(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        return (
            ToolValue(
                name="os_family",
                value=platform.system() or "unknown",
            ),
            ToolValue(
                name="orvyn_version",
                value=self._orvyn_version(),
            ),
            ToolValue(
                name="runtime_status",
                value="running",
            ),
            ToolValue(
                name="cpu_count",
                value=os.cpu_count() or 0,
            ),
            ToolValue(
                name="memory_total_bytes",
                value=self._memory_total_bytes(),
            ),
        )

    @staticmethod
    def _orvyn_version() -> str:
        try:
            return version("orvyn-assistant")
        except PackageNotFoundError:
            return "unknown"

    @staticmethod
    def _memory_total_bytes() -> int:
        try:
            pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")

            if not isinstance(pages, int):
                return 0

            if not isinstance(page_size, int):
                return 0

            if pages < 0 or page_size < 0:
                return 0

            return pages * page_size
        except (OSError, ValueError):
            return 0
