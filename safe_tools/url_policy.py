"""Configurable fail-closed browser URL policy."""

from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit, urlunsplit

from tool_runtime.execution import ToolInputValidationError


class BrowserUrlPolicy(Protocol):
    def authorize(self, value: str) -> str:
        ...


@dataclass(frozen=True, slots=True)
class AllowlistBrowserUrlPolicy:
    allowed_hosts: frozenset[str]
    allowed_schemes: frozenset[str] = frozenset({"http", "https"})
    max_url_chars: int = 2048
    _normalized_hosts: frozenset[str] = field(
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        if not self.allowed_hosts:
            raise ValueError(
                "browser host allowlist must not be empty."
            )

        if not self.allowed_schemes:
            raise ValueError(
                "browser scheme allowlist must not be empty."
            )

        normalized_schemes = frozenset(
            scheme.strip().lower()
            for scheme in self.allowed_schemes
        )

        if (
            "" in normalized_schemes
            or not normalized_schemes <= {"http", "https"}
        ):
            raise ValueError(
                "unsupported browser scheme policy."
            )

        if self.max_url_chars <= 0:
            raise ValueError(
                "max_url_chars must be positive."
            )

        normalized_hosts = frozenset(
            self._normalize_allowed_host(host)
            for host in self.allowed_hosts
        )

        object.__setattr__(
            self,
            "allowed_schemes",
            normalized_schemes,
        )
        object.__setattr__(
            self,
            "_normalized_hosts",
            normalized_hosts,
        )

    def authorize(self, value: str) -> str:
        if len(value) > self.max_url_chars:
            raise ToolInputValidationError(
                "URL is too long."
            )

        if not value or value != value.strip():
            raise ToolInputValidationError(
                "Malformed URL."
            )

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

        if scheme not in self.allowed_schemes:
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

        if normalized_host not in self._normalized_hosts:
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
    def _normalize_allowed_host(value: str) -> str:
        if not value or value != value.strip():
            raise ValueError(
                "browser allowlisted host is malformed."
            )

        forbidden = (
            "/",
            "\\",
            "@",
            ":",
            "?",
            "#",
            "[",
            "]",
        )

        if any(token in value for token in forbidden):
            raise ValueError(
                "browser allowlisted host is malformed."
            )

        try:
            normalized = (
                value
                .encode("idna")
                .decode("ascii")
                .lower()
                .rstrip(".")
            )
        except UnicodeError as exc:
            raise ValueError(
                "browser allowlisted host is invalid."
            ) from exc

        if not normalized:
            raise ValueError(
                "browser allowlisted host is malformed."
            )

        return normalized
