"""Thread-local subprocess runner with cancel-scoped process tracking."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

_Runner = Callable[..., subprocess.CompletedProcess[Any]]
_local = threading.local()
_registry_lock = threading.Lock()
# cancel scope id → active tracked Popen handles
_ACTIVE: dict[str, set[int]] = {}
_PROCS: dict[int, subprocess.Popen[Any]] = {}
# cancel scope id → Event set when cancel is requested (in-process loops can poll)
_CANCEL_FLAGS: dict[str, threading.Event] = {}


def disable_cwd_exe_search() -> None:
    """Stop Windows from resolving bare executable names in the current directory.

    Honoured by ``shutil.which`` (Python 3.12+) and by ``CreateProcess``; workspaces can be
    untrusted folders, so a planted ``openssl.exe`` there must never shadow the real one.
    """
    if sys.platform == "win32":
        os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")


def get_runner() -> _Runner:
    return getattr(_local, "runner", _default_run)


@contextlib.contextmanager
def set_runner(runner: _Runner) -> Iterator[None]:
    prev = getattr(_local, "runner", None)
    _local.runner = runner
    try:
        yield
    finally:
        if prev is None:
            if hasattr(_local, "runner"):
                delattr(_local, "runner")
        else:
            _local.runner = prev


@contextlib.contextmanager
def cancel_scope(scope: str | None) -> Iterator[None]:
    """Associate spawned subprocesses with a cancellable scope (e.g. assessment job id)."""
    prev = getattr(_local, "cancel_scope", None)
    _local.cancel_scope = scope
    if scope:
        with _registry_lock:
            _CANCEL_FLAGS.setdefault(scope, threading.Event()).clear()
    try:
        yield
    finally:
        _local.cancel_scope = prev
        if scope:
            with _registry_lock:
                _CANCEL_FLAGS.pop(scope, None)


def _current_cancel_scope() -> str | None:
    return getattr(_local, "cancel_scope", None)


def is_cancel_requested() -> bool:
    """True when the current cancel_scope has been cancelled (for in-process loops)."""
    scope = _current_cancel_scope()
    if not scope:
        return False
    with _registry_lock:
        event = _CANCEL_FLAGS.get(scope)
    return bool(event and event.is_set())


def _register(scope: str | None, proc: subprocess.Popen[Any]) -> int:
    token = id(proc)
    with _registry_lock:
        _PROCS[token] = proc
        if scope:
            _ACTIVE.setdefault(scope, set()).add(token)
    return token


def _unregister(token: int, scope: str | None) -> None:
    with _registry_lock:
        _PROCS.pop(token, None)
        if scope:
            bucket = _ACTIVE.get(scope)
            if bucket:
                bucket.discard(token)
                if not bucket:
                    _ACTIVE.pop(scope, None)


def kill_process_tree(proc: subprocess.Popen[Any]) -> bool:
    """Terminate process and children (Windows taskkill /T, POSIX killpg)."""
    if proc.poll() is not None:
        return False
    pid = proc.pid
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                check=False,
            )
        else:
            try:
                pgid = os.getpgid(pid)
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                return False
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    return True
                time.sleep(0.05)
            try:
                os.killpg(os.getpgid(pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(Exception):
                proc.kill()
        return True
    except Exception:  # noqa: BLE001
        with contextlib.suppress(Exception):
            proc.kill()
        return True


def kill_cancel_scope(scope: str) -> int:
    """Kill all subprocesses registered under a cancel scope; flag in-process cancel."""
    if not scope:
        return 0
    with _registry_lock:
        event = _CANCEL_FLAGS.get(scope)
        if event is None:
            event = threading.Event()
            _CANCEL_FLAGS[scope] = event
        event.set()
        tokens = list(_ACTIVE.get(scope, ()))
        procs = [_PROCS[t] for t in tokens if t in _PROCS]
    killed = 0
    for proc in procs:
        if kill_process_tree(proc):
            killed += 1
    return killed


def default_subprocess_timeout() -> float | None:
    raw = os.environ.get("PQDISCO_SUBPROCESS_TIMEOUT", "600").strip()
    if raw.lower() in ("", "none", "0", "false"):
        return None
    try:
        return float(raw)
    except ValueError:
        return 600.0


def _popen_kwargs(kwargs: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Split run()-style kwargs into Popen kwargs and run-only options."""
    run_only = {
        "check",
        "timeout",
        "capture_output",
        "text",
        "encoding",
        "errors",
        "input",
    }
    popen_kw = {k: v for k, v in kwargs.items() if k not in run_only}
    opts = {k: v for k, v in kwargs.items() if k in run_only}

    if opts.get("capture_output"):
        if "stdout" not in popen_kw:
            popen_kw["stdout"] = subprocess.PIPE
        if "stderr" not in popen_kw:
            popen_kw["stderr"] = subprocess.PIPE

    if sys.platform == "win32":
        flags = int(popen_kw.get("creationflags") or 0)
        popen_kw["creationflags"] = flags | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kw.setdefault("start_new_session", True)
    return popen_kw, opts


def tracked_completed_process(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    """Run a subprocess via Popen, register for cancel, return CompletedProcess."""
    popen_kw, opts = _popen_kwargs(dict(kwargs))
    scope = _current_cancel_scope()
    proc = subprocess.Popen(*args, **popen_kw)
    token = _register(scope, proc)
    try:
        communicate_kwargs: dict[str, Any] = {}
        if opts.get("input") is not None:
            communicate_kwargs["input"] = opts["input"]
        timeout = opts.get("timeout")
        if timeout is None and "timeout" not in kwargs:
            timeout = default_subprocess_timeout()
        try:
            stdout, stderr = proc.communicate(**communicate_kwargs, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            kill_process_tree(proc)
            raise subprocess.TimeoutExpired(
                cmd=exc.cmd,
                timeout=exc.timeout,
                output=exc.output,
                stderr=exc.stderr,
            ) from exc
        except BaseException:
            # Children run in their own process group and never see Ctrl+C; stop them with us.
            kill_process_tree(proc)
            raise
        rc = proc.returncode if proc.returncode is not None else proc.wait()
        if opts.get("text") or opts.get("encoding") or opts.get("errors"):
            enc = opts.get("encoding") or "utf-8"
            err_mode = opts.get("errors") or "strict"
            if isinstance(stdout, bytes):
                stdout = stdout.decode(enc, errors=err_mode)
            if isinstance(stderr, bytes):
                stderr = stderr.decode(enc, errors=err_mode)
        result = subprocess.CompletedProcess(
            args if len(args) == 1 and isinstance(args[0], (str, bytes)) else args,
            rc,
            stdout,
            stderr,
        )
        if opts.get("check") and rc != 0:
            raise subprocess.CalledProcessError(rc, result.args, output=stdout, stderr=stderr)
        return result
    finally:
        _unregister(token, scope)


def _default_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    return tracked_completed_process(*args, **kwargs)


def run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    if "timeout" not in kwargs:
        timeout = default_subprocess_timeout()
        if timeout is not None:
            kwargs["timeout"] = timeout
    return get_runner()(*args, **kwargs)