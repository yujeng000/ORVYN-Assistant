"""Tests for ORVYN version consistency."""

from pathlib import Path

from core.version import __version__


def test_version_matches_version_file() -> None:
    version_file = Path(__file__).parents[1] / "VERSION"

    assert version_file.read_text(encoding="utf-8").strip() == __version__
