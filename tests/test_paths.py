"""Packaged resources vs operator workspace resolution."""

from __future__ import annotations

import warnings

import pytest

from pqdisco import paths


def test_packaged_resources_exist():
    for d in (paths.rules_dir(), paths.collectors_dir(), paths.agents_dir(), paths.examples_dir()):
        assert d.is_dir(), d
    assert (paths.rules_dir() / "cnsa_algorithms.yaml").is_file()
    assert (paths.examples_dir() / "customer_profile.example.yaml").is_file()
    assert (paths.collectors_dir() / "network" / "tls_ssh_probe.py").is_file()


def test_workspace_env_wins(tmp_path, monkeypatch):
    monkeypatch.setenv(paths.WORKSPACE_ENV, str(tmp_path))
    assert paths.workspace_root() == tmp_path
    assert paths.third_party_dir() == tmp_path / "third_party"


def test_workspace_cwd_with_profiles(tmp_path, monkeypatch):
    monkeypatch.delenv(paths.WORKSPACE_ENV, raising=False)
    (tmp_path / "profiles").mkdir()
    monkeypatch.chdir(tmp_path)
    assert paths.workspace_root() == tmp_path


def test_workspace_falls_back_to_user_data_dir(tmp_path, monkeypatch):
    monkeypatch.delenv(paths.WORKSPACE_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(paths, "user_data_dir", lambda: tmp_path / "data")
    assert paths.workspace_root() == tmp_path / "data"


def test_tools_root_is_deprecated_alias(tmp_path, monkeypatch):
    monkeypatch.setenv(paths.WORKSPACE_ENV, str(tmp_path))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert paths.tools_root() == tmp_path
    assert any(issubclass(w.category, DeprecationWarning) for w in caught)


def test_init_creates_workspace(tmp_path, monkeypatch):
    from pqdisco.cli import main

    monkeypatch.setenv(paths.WORKSPACE_ENV, str(tmp_path))
    with pytest.raises(SystemExit) as exc:
        main(["init"])
    assert exc.value.code == 0
    assert (tmp_path / "targets.yaml").is_file()
    assert (tmp_path / "profiles" / "customer_profile.example.yaml").is_file()
    assert (tmp_path / "out" / "raw").is_dir()
