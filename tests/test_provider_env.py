"""Tests for explicit provider-scoped environment loading."""

import os
from pathlib import Path

import pytest

from config.provider_env import (
    load_provider_env,
    provider_env_path,
)
from core.errors import ConfigurationError


def _write_secret(
    root: Path,
    provider_id: str,
    content: str,
) -> Path:
    target = (
        root
        / "env"
        / "providers"
        / f"{provider_id}.env"
    )
    target.parent.mkdir(
        parents=True,
    )
    target.write_text(
        content,
        encoding="utf-8",
    )
    target.chmod(0o600)
    return target


def test_provider_env_path_is_canonical(
    tmp_path: Path,
) -> None:
    assert provider_env_path(
        "groq",
        project_root=tmp_path,
    ) == (
        tmp_path
        / "env"
        / "providers"
        / "groq.env"
    )


def test_loads_only_provider_allowlisted_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(
        "GROQ_API_KEY",
        raising=False,
    )
    monkeypatch.delenv(
        "GROQ_MODEL",
        raising=False,
    )

    _write_secret(
        tmp_path,
        "groq",
        (
            "GROQ_API_KEY=test-placeholder\n"
            "GROQ_MODEL=openai/gpt-oss-120b\n"
        ),
    )

    result = load_provider_env(
        "groq",
        project_root=tmp_path,
    )

    assert result.loaded_keys == (
        "GROQ_API_KEY",
        "GROQ_MODEL",
    )
    assert result.skipped_keys == ()
    assert os.environ["GROQ_MODEL"] == (
        "openai/gpt-oss-120b"
    )
    assert "test-placeholder" not in repr(
        result
    )


def test_existing_process_environment_wins_by_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "GEMINI_MODEL",
        "process-model",
    )

    _write_secret(
        tmp_path,
        "gemini",
        "GEMINI_MODEL=file-model\n",
    )

    result = load_provider_env(
        "gemini",
        project_root=tmp_path,
    )

    assert os.environ["GEMINI_MODEL"] == (
        "process-model"
    )
    assert result.loaded_keys == ()
    assert result.skipped_keys == (
        "GEMINI_MODEL",
    )


def test_override_is_explicit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "DEEPSEEK_MODEL",
        "process-model",
    )

    _write_secret(
        tmp_path,
        "deepseek",
        "DEEPSEEK_MODEL=file-model\n",
    )

    load_provider_env(
        "deepseek",
        project_root=tmp_path,
        override=True,
    )

    assert os.environ["DEEPSEEK_MODEL"] == (
        "file-model"
    )


def test_unknown_provider_is_rejected(
    tmp_path: Path,
) -> None:
    with pytest.raises(
        ConfigurationError,
        match="unsupported provider",
    ):
        load_provider_env(
            "unknown",
            project_root=tmp_path,
        )


def test_non_normalized_provider_is_rejected(
    tmp_path: Path,
) -> None:
    with pytest.raises(
        ConfigurationError,
        match="normalized lowercase",
    ):
        load_provider_env(
            "Groq",
            project_root=tmp_path,
        )


def test_provider_env_rejects_forbidden_key(
    tmp_path: Path,
) -> None:
    _write_secret(
        tmp_path,
        "groq",
        (
            "GROQ_API_KEY=test-placeholder\n"
            "PYTHONPATH=/tmp/evil\n"
        ),
    )

    with pytest.raises(
        ConfigurationError,
        match="forbidden key",
    ):
        load_provider_env(
            "groq",
            project_root=tmp_path,
        )


def test_provider_env_rejects_duplicate_key(
    tmp_path: Path,
) -> None:
    _write_secret(
        tmp_path,
        "gemini",
        (
            "GEMINI_MODEL=one\n"
            "GEMINI_MODEL=two\n"
        ),
    )

    with pytest.raises(
        ConfigurationError,
        match="duplicates a key",
    ):
        load_provider_env(
            "gemini",
            project_root=tmp_path,
        )


def test_provider_env_rejects_group_or_world_permissions(
    tmp_path: Path,
) -> None:
    target = _write_secret(
        tmp_path,
        "deepseek",
        "DEEPSEEK_MODEL=test-model\n",
    )
    target.chmod(0o644)

    with pytest.raises(
        ConfigurationError,
        match="owner-only",
    ):
        load_provider_env(
            "deepseek",
            project_root=tmp_path,
        )


def test_provider_env_rejects_symlink(
    tmp_path: Path,
) -> None:
    real = tmp_path / "real.env"
    real.write_text(
        "GROQ_MODEL=test-model\n",
        encoding="utf-8",
    )
    real.chmod(0o600)

    target = (
        tmp_path
        / "env"
        / "providers"
        / "groq.env"
    )
    target.parent.mkdir(
        parents=True,
    )
    target.symlink_to(real)

    with pytest.raises(
        ConfigurationError,
        match="must not be a symlink",
    ):
        load_provider_env(
            "groq",
            project_root=tmp_path,
        )
