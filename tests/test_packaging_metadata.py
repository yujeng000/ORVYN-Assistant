"""Static packaging metadata regression tests."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _declared_packages() -> list[str]:
    with (ROOT / "pyproject.toml").open("rb") as stream:
        metadata = tomllib.load(stream)
    packages = metadata["tool"]["setuptools"]["packages"]
    assert isinstance(packages, list)
    assert all(isinstance(package, str) for package in packages)
    return packages


def _runtime_packages() -> set[str]:
    packages: set[str] = set()
    for init_file in ROOT.rglob("__init__.py"):
        relative = init_file.parent.relative_to(ROOT)
        if any(
            part.startswith(".")
            or part
            in {
                "__pycache__",
                "build",
                "dist",
                "node_modules",
                "site-packages",
                "venv",
            }
            or part.endswith(".egg-info")
            for part in relative.parts
        ):
            continue
        package = ".".join(relative.parts)
        if package == "tests" or package.startswith("tests."):
            continue
        packages.add(package)
    return packages


def test_declared_packages_match_runtime_packages() -> None:
    declared = _declared_packages()

    assert len(declared) == len(set(declared))
    assert set(declared) == _runtime_packages()
    assert "knowledge.storage" in declared
    assert "channels.telegram" in declared
    assert "tests" not in declared


def test_every_declared_package_directory_exists() -> None:
    for package in _declared_packages():
        package_dir = ROOT.joinpath(*package.split("."))
        assert (package_dir / "__init__.py").is_file(), package
