"""Allowlisted browser URL validation tool."""

from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit, urlunsplit

from tool_runtime.contracts import ToolValue
from tool_runtime.execution import ToolInputValidationError


class BrowserOpenBackend(Protocol):
    def open(self, url: str) -> bool:
        ...


class ValidationOnlyBrowserBackend:
    """PHASE 8 backend: validates but does not touch host desktop."""

    def open(self, url: str) -> bool:
        return False


@dataclass(frozen=True, slots=True)
class BrowserToolConfig:
    allowed_hosts: frozenset[str]
    max_url_chars: int = 2048

    def __post_init__(self) -> None:
        if not self.allowed_hosts:
            raise ValueError("browser host allowlist must not be empty.")

        if self.max_url_chars <= 0:
            raise ValueError("max_url_chars must be positive.")


class BrowserUrlOpenTool:
    def __init__(
        self,
        *,
        config: BrowserToolConfig,
        backend: BrowserOpenBackend,
    ) -> None:
        self._config = config
        self._backend = backend
        self._allowed_hosts = frozenset(
            host.lower().rstrip(".")
            for host in config.allowed_hosts
        )

    def execute(
        self,
        inputs: tuple[ToolValue, ...],
    ) -> tuple[ToolValue, ...]:
        raw_url = self._string_input(inputs, "url")
        url = self._validate_url(raw_url)
        opened = self._backend.open(url)

        return (
            ToolValue(name="url", value=url),
            ToolValue(name="opened", value=opened),
            ToolValue(
                name="mode",
                value=(
                    "real"
                    if opened
                    else "validation_only"
                ),
            ),
        )

    def _validate_url(self, value: str) -> str:
        if len(value) > self._config.max_url_chars:
            raise ToolInputValidationError("URL is too long.")

        if not value or value != value.strip():
            raise ToolInputValidationError("Malformed URL.")

        forbidden = (
            "\x00",
            "\n",
            "\r",
            "\t",
            "`",
            "$(",
            "|",
            ";",
            "\\",
        )

        if any(token in value for token in forbidden):
            raise ToolInputValidationError(
                "Unsupported URL content."
            )

        try:
            parsed = urlsplit(value)
            port = parsed.port
        except ValueError as exc:
            raise ToolInputValidationError(
                "Malformed URL."
            ) from exc

        scheme = parsed.scheme.lower()

        if scheme not in {"http", "https"}:
            raise ToolInputValidationError(
                "Unsupported URL scheme."
            )

        if (
            parsed.username is not None
            or parsed.password is not None
        ):
            raise ToolInputValidationError(
                "URL credentials are forbidden."
            )

        hostname = parsed.hostname

        if hostname is None:
            raise ToolInputValidationError(
                "URL hostname is required."
            )

        try:
            normalized_host = (
                hostname
                .encode("idna")
                .decode("ascii")
                .lower()
                .rstrip(".")
            )
        except UnicodeError as exc:
            raise ToolInputValidationError(
                "Invalid URL hostname."
            ) from exc

        if normalized_host not in self._allowed_hosts:
            raise ToolInputValidationError(
                "URL hostname is not allowlisted."
            )

        if port is not None:
            if scheme == "http" and port != 80:
                raise ToolInputValidationError(
                    "Unsupported HTTP port."
                )

            if scheme == "https" and port != 443:
                raise ToolInputValidationError(
                    "Unsupported HTTPS port."
                )

        netloc = normalized_host

        if port is not None:
            netloc = f"{normalized_host}:{port}"

        return urlunsplit(
            (
                scheme,
                netloc,
                parsed.path or "/",
                parsed.query,
                parsed.fragment,
            )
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
