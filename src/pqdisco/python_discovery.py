"""Discover a Python 3.14+ interpreter: native locations first, then machine extras."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Iterator

MIN_VERSION = (3, 14)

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


def _is_usable(exe: Path) -> bool:
    if not exe.is_file():
        return False
    ver = _version_of(exe)
    return ver is not None and ver >= MIN_VERSION


def _iter_path_candidates() -> Iterator[Path]:
    # Current process first when already 3.14+
    cur = Path(sys.executable)
    if cur.is_file():
        yield cur

    names = ("python3.14", "python3", "python")
    for name in names:
        found = shutil.which(name)
        if found:
            yield Path(found)

    # Windows py launcher
    if os.name == "nt":
        py = shutil.which("py")
        if py:
            try:
                proc = subprocess.run(
                    [py, "-3.14", "-c", "import sys; print(sys.executable)"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    yield Path(proc.stdout.strip())
            except (OSError, subprocess.TimeoutExpired):
                pass


def _iter_native_roots() -> Iterator[Path]:
    home = Path.home()
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA", "")
        if local:
            prog = Path(local) / "Programs" / "Python"
            if prog.is_dir():
                for child in sorted(prog.glob("Python3*"), reverse=True):
                    yield child
        for root in (Path(r"C:\Python314"), Path(r"C:\Python3"), Path(r"C:\Python")):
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
        for name in ("python.exe", "python3.14.exe", "python3.exe"):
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
        for name in ("python3.14", "python3", "python"):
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


def discover_python_or_current() -> Path:
    """Prefer discovered 3.14+; fall back to sys.executable."""
    found = discover_python()
    return found if found is not None else Path(sys.executable).resolve()


def format_search_order() -> str:
    lines = [
        "1. PATH / current interpreter / py -3.14 / python3.14 / python3 / python",
        "2. Native roots (Windows LocalAppData\\Programs\\Python, C:\\Python3xx; Unix /usr/bin, /usr/local/bin, ~/.local/bin)",
        f"3. Extra roots from ${EXTRA_ROOTS_ENV} (separated by {os.pathsep!r})",
    ]
    return "\n".join(lines)
