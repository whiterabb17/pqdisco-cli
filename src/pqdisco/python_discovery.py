"""Discover a Python 3.12+ interpreter: native locations first, then machine extras."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Iterator

MIN_VERSION = (3, 12)
# Newest known minor first; the version probe still filters anything below MIN_VERSION.
_NEWEST_MINOR = 14
_MINORS = tuple(range(_NEWEST_MINOR, MIN_VERSION[1] - 1, -1))
_VERSIONED_NAMES = tuple(f"python3.{m}" for m in _MINORS)

# Optional extra install roots searched after PATH and native roots (os.pathsep-separated).
EXTRA_ROOTS_ENV = "PQDISCO_PYTHON_ROOTS"


def _version_of(exe: Path) -> tuple[int, int, int] | None:
    try:
        proc = subprocess.run(
            [str(exe), "-c", "import sys; print('.'.join(map(str, sys.version_info[:3])))"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    parts = (proc.stdout or "").strip().split(".")
    if len(parts) < 2:
        return None
    try:
        major, minor = int(parts[0]), int(parts[1])
        micro = int(parts[2]) if len(parts) > 2 else 0
        return major, minor, micro
    except ValueError:
        return None


def _iter_path_candidates() -> Iterator[Path]:
    # Current process first when already new enough
    cur = Path(sys.executable)
    if cur.is_file():
        yield cur

    names = (*_VERSIONED_NAMES, "python3", "python")
    for name in names:
        found = shutil.which(name)
        if found:
            yield Path(found)

    # Windows py launcher
    if os.name == "nt":
        py = shutil.which("py")
        if py:
            for minor in _MINORS:
                try:
                    proc = subprocess.run(
                        [py, f"-3.{minor}", "-c", "import sys; print(sys.executable)"],
                        capture_output=True,
                        text=True,
                        timeout=8,
                        check=False,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    continue
                if proc.returncode == 0 and proc.stdout.strip():
                    yield Path(proc.stdout.strip())


def _iter_native_roots() -> Iterator[Path]:
    home = Path.home()
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA", "")
        if local:
            prog = Path(local) / "Programs" / "Python"
            if prog.is_dir():
                for child in sorted(prog.glob("Python3*"), reverse=True):
                    yield child
        for minor in _MINORS:
            yield Path(rf"C:\Python3{minor}")
        for root in (Path(r"C:\Python3"), Path(r"C:\Python")):
            yield root
    else:
        for root in (
            Path("/usr/bin"),
            Path("/usr/local/bin"),
            home / ".local" / "bin",
        ):
            yield root


def _iter_extra_roots() -> Iterator[Path]:
    for raw in os.environ.get(EXTRA_ROOTS_ENV, "").split(os.pathsep):
        if raw.strip():
            yield Path(raw.strip())


def _exe_in_root(root: Path) -> Iterator[Path]:
    if not root.exists():
        return
    if root.is_file():
        yield root
        return
    if os.name == "nt":
        for name in ("python.exe", *(f"{n}.exe" for n in _VERSIONED_NAMES), "python3.exe"):
            cand = root / name
            if cand.is_file():
                yield cand
        # Nested Python3xx folders under a parent root
        for child in sorted(root.glob("Python3*"), reverse=True):
            for name in ("python.exe", "python3.exe"):
                cand = child / name
                if cand.is_file():
                    yield cand
    else:
        for name in (*_VERSIONED_NAMES, "python3", "python"):
            cand = root / name
            if cand.is_file():
                yield cand


def iter_python_candidates() -> Iterator[Path]:
    """Yield unique candidate executables in search order (not yet version-filtered)."""
    seen: set[str] = set()

    def _emit(p: Path) -> Iterator[Path]:
        key = str(p.resolve()) if p.exists() else str(p)
        if key in seen:
            return
        seen.add(key)
        yield p

    for p in _iter_path_candidates():
        yield from _emit(p)
    for root in _iter_native_roots():
        for p in _exe_in_root(root):
            yield from _emit(p)
    for root in _iter_extra_roots():
        for p in _exe_in_root(root):
            yield from _emit(p)


def discover_python(*, min_version: tuple[int, int] = MIN_VERSION) -> Path | None:
    """Return first usable Python >= min_version, or None."""
    want = (min_version[0], min_version[1], 0)
    for cand in iter_python_candidates():
        ver = _version_of(cand)
        if ver is not None and ver >= want:
            return cand.resolve()
    return None


def format_search_order() -> str:
    launcher = " / ".join(f"py -3.{m}" for m in _MINORS)
    lines = [
        f"1. PATH / current interpreter / {launcher} / {' / '.join(_VERSIONED_NAMES)} / python3 / python",
        "2. Native roots (Windows LocalAppData\\Programs\\Python, C:\\Python3xx; Unix /usr/bin, /usr/local/bin, ~/.local/bin)",
        f"3. Extra roots from ${EXTRA_ROOTS_ENV} (separated by {os.pathsep!r})",
    ]
    return "\n".join(lines)
