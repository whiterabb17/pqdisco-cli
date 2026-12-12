"""Atomic file writes and per-path locks shared by CLI, API, and POA&M store."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import yaml

_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()


def _lock_for(path: Path) -> threading.RLock:
    key = str(Path(path).resolve()).lower()
    with _LOCKS_GUARD:
        lock = _LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOCKS[key] = lock
        return lock


_HELD = threading.local()
LOCK_TIMEOUT_S = 30.0


def _os_lock(fh: Any, timeout: float) -> None:
    import time

    deadline = time.monotonic() + timeout
    while True:
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"could not lock {getattr(fh, 'name', '?')} within {timeout}s") from None
            time.sleep(0.05)


def _os_unlock(fh: Any) -> None:
    try:
        if os.name == "nt":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


@contextmanager
def path_lock(path: Path, *, timeout: float | None = None) -> Iterator[None]:
    """Serialize read-modify-write cycles on one file across threads *and* processes.

    Re-entrant per thread. The cross-process part is an OS lock on a ``.<name>.lock``
    sidecar, so a ``pqdisco report`` subprocess and an API edit cannot interleave.
    """
    path = Path(path)
    lock = _lock_for(path)
    key = str(path.resolve()).lower()
    with lock:
        held: dict[str, int] = getattr(_HELD, "depth", None) or {}
        _HELD.depth = held
        if held.get(key):
            held[key] += 1
            try:
                yield
            finally:
                held[key] -= 1
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        sidecar = path.parent / f".{path.name}.lock"
        with open(sidecar, "a+b") as fh:
            _os_lock(fh, LOCK_TIMEOUT_S if timeout is None else timeout)
            held[key] = 1
            try:
                yield
            finally:
                held[key] = 0
                _os_unlock(fh)


def _replace_with_retry(src: str, dst: Path, attempts: int = 40, delay: float = 0.05) -> None:
    """os.replace, retrying on Windows sharing violations (an unlocked reader holding ``dst`` open)."""
    import time

    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if os.name != "nt" or i == attempts - 1:
                raise
            time.sleep(delay)


def read_text(path: Path, *, encoding: str = "utf-8") -> str:
    """Read via the active :mod:`pqdisco.storage` store (decrypts when sealed)."""
    from pqdisco.storage import read_text as _read_text

    return _read_text(Path(path), encoding=encoding)


def read_bytes(path: Path) -> bytes:
    from pqdisco.storage import read_bytes as _read_bytes

    return _read_bytes(Path(path))


def read_yaml(path: Path) -> Any:
    text = read_text(path)
    return yaml.safe_load(text) or {}


def read_json(path: Path) -> Any:
    return json.loads(read_text(path))


def atomic_write_text(path: Path, text: str, *, encoding: str = "utf-8") -> Path:
    """Write via the active :mod:`pqdisco.storage` store (atomic; may encrypt)."""
    from pqdisco.storage import write_text

    return write_text(Path(path), text, encoding=encoding)


def atomic_write_bytes(path: Path, data: bytes) -> Path:
    """Write bytes via the active storage store (atomic; may encrypt)."""
    from pqdisco.storage import write_bytes

    return write_bytes(Path(path), data)


def atomic_write_yaml(path: Path, data: Any) -> Path:
    return atomic_write_text(path, yaml.safe_dump(data, sort_keys=False, allow_unicode=True))


def atomic_write_json(path: Path, data: Any, *, indent: int = 2) -> Path:
    return atomic_write_text(path, json.dumps(data, indent=indent, ensure_ascii=False, default=str) + "\n")
