"""Cancel-scoped subprocess kill registry (proc.cancel_scope)."""

from __future__ import annotations

import subprocess
import sys
import time

from pqdisco.proc import cancel_scope, is_cancel_requested, kill_cancel_scope, run


def test_is_cancel_requested_flags_in_process_loops():
    scope = "test-job-flag"
    seen: list[bool] = []

    def worker() -> None:
        with cancel_scope(scope):
            seen.append(is_cancel_requested())
            kill_cancel_scope(scope)
            seen.append(is_cancel_requested())

    worker()
    assert seen == [False, True]


def test_kill_cancel_scope_terminates_tracked_child():
    scope = "test-job-cancel"
    script = (
        "import time\n"
        "print('sleeping', flush=True)\n"
        "time.sleep(120)\n"
    )
    import threading

    rc_holder: list[int | None] = [None]

    def worker() -> None:
        with cancel_scope(scope):
            try:
                completed = run(
                    [sys.executable, "-c", script],
                    capture_output=True,
                    timeout=120,
                )
                rc_holder[0] = completed.returncode
            except subprocess.TimeoutExpired:
                rc_holder[0] = -9

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    time.sleep(0.4)
    killed = kill_cancel_scope(scope)
    assert killed >= 1
    thread.join(timeout=10)
    assert rc_holder[0] is not None