"""Regression tests for path jail / run_id hardening (open-core)."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqdisco.run_manifest import run_dir, sanitize_path_id


def test_sanitize_path_id_rejects_traversal():
    with pytest.raises(ValueError):
        sanitize_path_id("../etc", field="run_id")
    with pytest.raises(ValueError):
        sanitize_path_id("a/b", field="run_id")
    with pytest.raises(ValueError):
        sanitize_path_id("..", field="host_id")
    with pytest.raises(ValueError):
        sanitize_path_id("acme__corp", field="customer_id")
    assert sanitize_path_id("20260101T000000Z-abcd1234", field="run_id")


def test_run_dir_rejects_escape(tmp_path: Path):
    with pytest.raises(ValueError):
        run_dir(tmp_path, "../../outside")
