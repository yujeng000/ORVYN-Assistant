"""Explicit loader for provider-scoped local environment files.

Provider env files are never loaded implicitly on import. External process
environment variables remain authoritative unless override=True is requested.
"""

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from core.errors import ConfigurationError

_PROVIDER_KEYS: dict[str, frozenset[str]] = {
    "deepseek": frozenset(
        {
            "DEEPSEEK_API_KEY",
            "DEEPSEEK_MODEL",
            "DEEPSEEK_BASE_URL",
        }
    ),
    "gemini": frozenset(
        {
            "GEMINI_API_KEY",
            "GEMINI_MODEL",
            "GEMINI_BASE_URL",
        }
    ),
    "groq": frozenset(
        {
            "GROQ_API_KEY",
            "GROQ_MODEL",
            "GROQ_BASE_URL",
        }
    ),
    "orvyn": frozenset(
        {
            "ORVYN_MODEL_ROOT",
            "ORVYN_MODEL_ID",
            "ORVYN_RUNTIME",
        }
    ),
}

_KEY_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]*$")


@dataclass(frozen=True, slots=True)
class ProviderEnvLoadResult:
    """Metadata-only result. Secret values are never retained or exposed."""

    provider_id: str
    path: Path
    loaded_keys: tuple[str, ...]
    skipped_keys: tuple[str, ...]


def provider_env_path(
    provider_id: str,
    *,
    project_root: Path | None = None,
) -> Path:
    """Return the canonical local env-file path for one provider."""

    normalized = _normalize_provider_id(provider_id)
    root = (
        Path(__file__).resolve().parents[1]
        if project_root is None
        else project_root.resolve()
    )

    return root / "env" / "providers" / f"{normalized}.env"


def load_provider_env(
    provider_id: str,
    *,
    project_root: Path | None = None,
    override: bool = False,
) -> ProviderEnvLoadResult:
    """Load one provider env file into process environment explicitly.

    Only the provider-specific allowlisted variable names are accepted.
    Existing process variables win by default. The local secret file must
    be a regular, non-symlink file with no group/world permissions.
    """

    normalized = _normalize_provider_id(provider_id)
    path = provider_env_path(
        normalized,
        project_root=project_root,
    )

    _validate_secret_file(path)

    allowed_keys = _PROVIDER_KEYS[normalized]
    parsed = _parse_env_file(
        path,
        allowed_keys=allowed_keys,
    )

    loaded: list[str] = []
    skipped: list[str] = []

    for key, value in parsed.items():
        if key in os.environ and not override:
            skipped.append(key)
            continue

        os.environ[key] = value
        loaded.append(key)

    return ProviderEnvLoadResult(
        provider_id=normalized,
        path=path,
        loaded_keys=tuple(sorted(loaded)),
        skipped_keys=tuple(sorted(skipped)),
    )


def _normalize_provider_id(provider_id: str) -> str:
    normalized = provider_id.strip().casefold()

    if normalized != provider_id:
        raise ConfigurationError(
            "provider_id must be normalized lowercase."
        )

    if normalized not in _PROVIDER_KEYS:
        raise ConfigurationError(
            "unsupported provider environment."
        )

    return normalized


def _validate_secret_file(path: Path) -> None:
    if path.is_symlink():
        raise ConfigurationError(
            "provider env file must not be a symlink."
        )

    try:
        info = path.stat()
    except OSError as exc:
        raise ConfigurationError(
            "provider env file is unavailable."
        ) from exc

    if not stat.S_ISREG(info.st_mode):
        raise ConfigurationError(
            "provider env path must be a regular file."
        )

    if stat.S_IMODE(info.st_mode) & 0o077:
        raise ConfigurationError(
            "provider env file permissions must be owner-only."
        )


def _parse_env_file(
    path: Path,
    *,
    allowed_keys: frozenset[str],
) -> dict[str, str]:
    try:
        lines = path.read_text(
            encoding="utf-8"
        ).splitlines()
    except (OSError, UnicodeError) as exc:
        raise ConfigurationError(
            "provider env file could not be read."
        ) from exc

    values: dict[str, str] = {}

    for line_number, raw_line in enumerate(
        lines,
        start=1,
    ):
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        if line.startswith("export "):
            raise ConfigurationError(
                f"provider env line {line_number} uses forbidden shell syntax."
            )

        if "=" not in line:
            raise ConfigurationError(
                f"provider env line {line_number} must use KEY=VALUE."
            )

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()

        if not _KEY_PATTERN.fullmatch(key):
            raise ConfigurationError(
                f"provider env line {line_number} has invalid key syntax."
            )

        if key not in allowed_keys:
            raise ConfigurationError(
                f"provider env line {line_number} contains a forbidden key."
            )

        if key in values:
            raise ConfigurationError(
                f"provider env line {line_number} duplicates a key."
            )

        values[key] = value

    return values
