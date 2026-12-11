"""Core test setup: always exercise the community edition, even if plugins are installed."""

from __future__ import annotations

import os

import pytest

from pqdisco import plugins

os.environ[plugins.DISABLE_ENV] = "1"


@pytest.fixture(autouse=True)
def _community_edition(monkeypatch, tmp_path):
    monkeypatch.setenv(plugins.DISABLE_ENV, "1")
    # Never read or write the developer's real workspace / per-user data folder.
    monkeypatch.setenv("PQDISCO_HOME", str(tmp_path / "workspace"))
    monkeypatch.setattr("pqdisco.paths.user_data_dir", lambda: tmp_path / "user-data")
    monkeypatch.setattr("pqdisco.doctor.user_data_dir", lambda: tmp_path / "user-data")
    plugins.reset_cache()
    yield
    plugins.reset_cache()
