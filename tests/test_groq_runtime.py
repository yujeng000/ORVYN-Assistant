"""Tests for explicit Groq runtime bootstrap."""

from pathlib import Path

from config.provider_env import provider_env_path
from providers.groq.runtime import load_groq_provider_registration


def _write_groq_env(root: Path) -> Path:
    path = provider_env_path(
        "groq",
        project_root=root,
    )
    path.parent.mkdir(
        parents=True,
    )
    path.write_text(
        (
            "GROQ_API_KEY=unit-test-placeholder\n"
            "GROQ_MODEL=openai/gpt-oss-120b\n"
            "GROQ_BASE_URL=https://api.groq.com/openai/v1\n"
        ),
        encoding="utf-8",
    )
    path.chmod(0o600)
    return path


def test_runtime_bootstrap_returns_external_registration(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.delenv(
        "GROQ_API_KEY",
        raising=False,
    )
    monkeypatch.delenv(
        "GROQ_MODEL",
        raising=False,
    )
    monkeypatch.delenv(
        "GROQ_BASE_URL",
        raising=False,
    )

    _write_groq_env(tmp_path)

    registration = load_groq_provider_registration(
        project_root=tmp_path,
    )

    assert registration.identity.provider_id == "groq"
    assert registration.identity.provider_type == "external_api"

    provider = registration.factory()

    assert provider.name == "groq"
    assert "unit-test-placeholder" not in repr(
        registration.identity
    )
