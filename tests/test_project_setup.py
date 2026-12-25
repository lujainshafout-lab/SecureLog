"""Initial smoke tests for project structure, imports, and CLI entrypoint."""

from pathlib import Path
import importlib

import securelog
from securelog import cli


def test_package_metadata() -> None:
    """Verify package metadata and cross-platform project paths."""
    assert securelog.__version__ == "1.0.0"
    assert securelog.__app_name__ == "SecureLog AI"
    assert isinstance(securelog.PROJECT_ROOT, Path)
    assert securelog.PROJECT_ROOT.is_dir()


def test_required_directories_exist() -> None:
    """Verify all expected project directories are present."""
    expected_dirs = [
        securelog.PROJECT_ROOT / "securelog",
        securelog.PROJECT_ROOT / "data" / "raw",
        securelog.PROJECT_ROOT / "data" / "ground_truth",
        securelog.PROJECT_ROOT / "models",
        securelog.PROJECT_ROOT / "reports",
        securelog.PROJECT_ROOT / "templates",
        securelog.PROJECT_ROOT / "tests",
        securelog.PROJECT_ROOT / "docs",
    ]
    for directory in expected_dirs:
        assert directory.is_dir(), f"Missing directory: {directory}"


def test_modules_importable() -> None:
    """Verify all scaffolded modules import cleanly."""
    module_names = [
        "securelog.generator",
        "securelog.parser",
        "securelog.features",
        "securelog.rules",
        "securelog.model",
        "securelog.evaluation",
        "securelog.report",
        "securelog.cli",
    ]
    for name in module_names:
        module = importlib.import_module(name)
        assert module is not None


def test_cli_main_returns_zero() -> None:
    """Verify the CLI entrypoint executes cleanly with default arguments."""
    assert cli.main([]) == 0
