"""Workspace storage hook (``pqdisco.storage`` plugin group).

Core collectors, scoring, reports and ingest route durable artifacts through
:func:`get`. The default :class:`PlainStore` keeps today's on-disk plaintext
behaviour. An embedding application (such as the paid PQDisco Enterprise UI) may
:func:`pqdisco.plugins.register` an encrypting store.

See ``docs/plugin-contract.md``.
"""

from __future__ import annotations

import os
import secrets
import shutil
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Protocol

from pqdisco.paths import workspace_root

GROUP_STORAGE = "pqdisco.storage"


class Storage(Protocol):
    """IO funnel for durable workspace artifacts."""

    def read_bytes(self, path: Path) -> bytes: ...

    def write_bytes(self, path: Path, data: bytes) -> Path: ...

    def exists(self, path: Path) -> bool: ...

    def iter(self, directory: Path, *, pattern: str = "*") -> Iterator[Path]: ...

    def staging_dir(self, *, purpose: str = "collect") -> Path: ...

    def ingest_and_shred(self, staging_file: Path, dest: Path) -> Path: ...


@dataclass(frozen=True)
class StoragePlugin:
    """Entry-point / register payload for ``pqdisco.storage`` (first wins)."""

    name: str
    factory: Callable[[], Storage]


def _replace_with_retry(src: str, dst: Path, attempts: int = 40, delay: float = 0.05) -> None:
    import time

    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if os.name != "nt" or i == attempts - 1:
                raise
            time.sleep(delay)


class PlainStore:
    """Default open-source store: atomic plaintext writes, no encryption."""

    def read_bytes(self, path: Path) -> bytes:
        return Path(path).read_bytes()

    def write_bytes(self, path: Path, data: bytes) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            _replace_with_retry(tmp_name, path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return path

    def exists(self, path: Path) -> bool:
        return Path(path).is_file()

    def iter(self, directory: Path, *, pattern: str = "*") -> Iterator[Path]:
        d = Path(directory)
        if not d.is_dir():
            return iter(())
        return (p for p in sorted(d.glob(pattern)) if p.is_file())

    def staging_dir(self, *, purpose: str = "collect") -> Path:
        root = workspace_root() / "out" / ".staging" / purpose
        root.mkdir(parents=True, exist_ok=True)
        d = root / secrets.token_hex(8)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def ingest_and_shred(self, staging_file: Path, dest: Path) -> Path:
        staging_file = Path(staging_file)
        data = staging_file.read_bytes()
        written = self.write_bytes(dest, data)
        _secure_unlink(staging_file)
        return written


_STORE: Storage | None = None
_PLAIN = PlainStore()


def set_store(store: Storage | None) -> None:
    """Install or clear the process-wide store (tests / embedding UI registration)."""
    global _STORE
    _STORE = store


def reset() -> None:
    """Drop any installed store so the next :func:`get` reloads plugins."""
    set_store(None)


def get() -> Storage:
    """Return the active store (registered plugin, else :class:`PlainStore`)."""
    global _STORE
    if _STORE is not None:
        return _STORE
    store = _load_plugin_store()
    _STORE = store if store is not None else _PLAIN
    return _STORE


def _load_plugin_store() -> Storage | None:
    try:
        from pqdisco import plugins
    except Exception:
        return None
    try:
        items = plugins.storage_plugins()
    except Exception:
        items = []
    for item in items:
        try:
            store = _coerce_store(item)
            if store is not None:
                return store
        except Exception as exc:  # noqa: BLE001
            import sys

            print(f"pqdisco: skipping storage plugin ({exc})", file=sys.stderr)
    return None


def _coerce_store(obj: object) -> Storage | None:
    if isinstance(obj, StoragePlugin):
        return obj.factory()
    if callable(obj) and not isinstance(obj, type):
        obj = obj()
        if isinstance(obj, StoragePlugin):
            return obj.factory()
        if hasattr(obj, "read_bytes") and hasattr(obj, "write_bytes"):
            return obj  # type: ignore[return-value]
    if hasattr(obj, "read_bytes") and hasattr(obj, "write_bytes"):
        return obj  # type: ignore[return-value]
    return None


def read_bytes(path: Path) -> bytes:
    return get().read_bytes(Path(path))


def write_bytes(path: Path, data: bytes) -> Path:
    return get().write_bytes(Path(path), data)


def read_text(path: Path, *, encoding: str = "utf-8") -> str:
    return read_bytes(path).decode(encoding)


def write_text(path: Path, text: str, *, encoding: str = "utf-8") -> Path:
    return write_bytes(path, text.encode(encoding))


def exists(path: Path) -> bool:
    return get().exists(Path(path))


def iter_files(directory: Path, *, pattern: str = "*") -> Iterator[Path]:
    return get().iter(Path(directory), pattern=pattern)


def staging_dir(*, purpose: str = "collect") -> Path:
    return get().staging_dir(purpose=purpose)


def ingest_and_shred(staging_file: Path, dest: Path) -> Path:
    return get().ingest_and_shred(Path(staging_file), Path(dest))


def promote(path: Path) -> Path:
    """Re-write an existing plaintext file through the active store.

    Collectors and remote agents often write plaintext to a path the parent
    process chose. Call ``promote`` afterwards so an encrypting store can seal
    the bytes. Already-encrypted files (magic ``PQDENC1``) are left alone.
    """
    path = Path(path)
    if not path.is_file():
        return path
    raw = path.read_bytes()
    if raw.startswith(b"PQDENC1"):
        return path
    return write_bytes(path, raw)


@contextmanager
def materialize_plaintext(path: Path) -> Iterator[Path]:
    """Yield a plaintext path for child processes that still use ``Path.read_text``.

    If ``path`` is sealed (``PQDENC1``), decrypt into a temp file and shred it on exit.
    Plaintext files are yielded as-is (no copy).
    """
    path = Path(path)
    if not path.is_file():
        yield path
        return
    on_disk = path.read_bytes()
    if not on_disk.startswith(b"PQDENC1"):
        yield path
        return
    plain = read_bytes(path)
    fd, tmp_name = tempfile.mkstemp(prefix=".pqdisco-plain.", suffix=path.suffix)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(plain)
            fh.flush()
            os.fsync(fh.fileno())
        yield Path(tmp_name)
    finally:
        _secure_unlink(Path(tmp_name))


def _secure_unlink(path: Path) -> None:
    """Best-effort overwrite then delete a staging file."""
    path = Path(path)
    try:
        if path.is_file():
            size = path.stat().st_size
            with open(path, "r+b", buffering=0) as fh:
                fh.write(os.urandom(size) if size > 0 else b"")
                fh.flush()
                os.fsync(fh.fileno())
    except OSError:
        pass
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
    try:
        parent = path.parent
        if parent.is_dir() and not any(parent.iterdir()):
            parent.rmdir()
    except OSError:
        pass


def shred_tree(directory: Path) -> None:
    """Secure-unlink files under a staging directory, then remove it."""
    directory = Path(directory)
    if not directory.exists():
        return
    for root, _dirs, files in os.walk(directory, topdown=False):
        for name in files:
            _secure_unlink(Path(root) / name)
        try:
            Path(root).rmdir()
        except OSError:
            shutil.rmtree(root, ignore_errors=True)
