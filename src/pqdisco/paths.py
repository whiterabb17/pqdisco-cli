"""Resolve packaged resources and the operator workspace.

Two roots, never mixed:

* ``resources_root()`` — read-only data shipped inside the ``pqdisco`` package
  (``rules/``, ``collectors/``, ``agents/``, ``examples/``).
* ``workspace_root()`` — the operator's writable engagement directory
  (``profiles/``, ``out/``, ``third_party/``).
"""

from __future__ import annotations

import os
import sys
import warnings
from importlib.resources import files
from pathlib import Path

WORKSPACE_ENV = "PQDISCO_HOME"


def resources_root() -> Path:
    return Path(str(files("pqdisco").joinpath("_data")))


def user_data_dir() -> Path:
    """Per-user data directory (fallback workspace; plugins may store config here)."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "pqdisco"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "pqdisco"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "pqdisco"


def workspace_root() -> Path:
    """``$PQDISCO_HOME``, else the cwd when it holds ``profiles/`` or ``out/``, else the user data dir."""
    env = os.environ.get(WORKSPACE_ENV, "").strip()
    if env:
        return Path(env).expanduser()
    cwd = Path.cwd()
    if (cwd / "profiles").is_dir() or (cwd / "out").is_dir():
        return cwd
    return user_data_dir()


def tools_root() -> Path:
    """Deprecated alias for ``workspace_root()`` (removed in pqdisco 3.0)."""
    warnings.warn(
        "pqdisco.paths.tools_root() is deprecated; use workspace_root() or resources_root()",
        DeprecationWarning,
        stacklevel=2,
    )
    return workspace_root()


def rules_dir(root: Path | None = None) -> Path:
    return (root or resources_root()) / "rules"


def collectors_dir(root: Path | None = None) -> Path:
    return (root or resources_root()) / "collectors"


def agents_dir(root: Path | None = None) -> Path:
    return (root or resources_root()) / "agents"


def examples_dir() -> Path:
    return resources_root() / "examples"


def third_party_dir() -> Path:
    return workspace_root() / "third_party"
