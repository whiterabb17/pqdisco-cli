"""Medium polish: HMAC PUT sparsity, per-device depth, via_jump remote_ssh."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml
from pqdisco.profile import expand_profile
from pqdisco.remote_collect import (
    _collect_ssh_device,
    _collect_winrm_device,
    resolve_jump_for_device,
)

_ROOT = Path(__file__).resolve().parents[1]
_COLLECTOR = collectors_dir() / "network"
if str(_COLLECTOR) not in sys.path:
    sys.path.insert(0, str(_COLLECTOR))

from tls_ssh_probe import _target_depth  # noqa: E402

TOKEN = "test-token-polish"


def _h() -> dict[str, str]:
    return {"X-PQDisco-Token": TOKEN}


def test_expand_device_probes_depth_onto_targets():
    expanded = expand_profile(
        {
            "customer": {"id": "d"},
            "probe_depth": "deep",
            "probes": {"depth": "deep"},
            "devices": [
                {
                    "name": "web1",
                    "ip": "192.0.2.20",
                    "role": "web",
                    "probes": {"tls": True, "tls_port": 443, "depth": "standard"},
                }
            ],
        }
    )
    tls = expanded["tls_targets"][0]
    assert tls.get("probe_depth") == "standard"
    assert _target_depth(tls, expanded, None) == "standard"
    assert _target_depth(tls, expanded, "deep") == "deep"


def test_resolve_jump_for_device_profile_wins():
    from pqdisco.remote_collect import device_wants_jump

    device = {"via_jump": "device-bastion.example"}
    profile = {"probes": {"jump_host": {"host": "primary-jump", "port": 2222}}}
    assert resolve_jump_for_device(device, profile) == {
        "host": "primary-jump",
        "port": 2222,
    }
    assert resolve_jump_for_device({"via_jump": "only-bastion"}, {}) == {
        "host": "only-bastion",
        "port": 22,
    }
    assert resolve_jump_for_device({"via_jump": False}, {"probes": {}}) is None
    # Profile probes.via_jump enables remote_ssh jump parity with TLS probes
    assert device_wants_jump({}, {"probes": {"via_jump": True, "jump_host": {"host": "j"}}})
    assert resolve_jump_for_device(
        {"probes": {"via_jump": "nested-bastion"}},
        {},
    ) == {"host": "nested-bastion", "port": 22}


def test_remote_ssh_via_jump_uses_sock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SSH_USER", "audit")
    monkeypatch.setenv("SSH_PASSWORD", "secret")
    out_raw = tmp_path / "raw"
    device = {
        "name": "app01",
        "ip": "10.0.0.5",
        "collection": "remote_ssh",
        "via_jump": "bastion.example",
        "username": "audit",
        "credential_env": "SSH_PASSWORD",
    }
    profile = {"customer": {"id": "acme"}, "probes": {"jump_host": {"host": "bastion.example"}}}

    channel = MagicMock(name="channel")
    transport = MagicMock(name="transport")
    transport.open_channel.return_value = channel

    jump_client = MagicMock(name="jump")
    jump_client.get_transport = MagicMock(return_value=transport)

    target_client = MagicMock(name="target")
    stdout = MagicMock()
    stdout.channel.recv_exit_status.return_value = 0
    stderr = MagicMock()
    stderr.read.return_value = b""
    target_client.exec_command.return_value = (None, stdout, stderr)
    sftp = MagicMock()
    sftp.__enter__ = MagicMock(return_value=sftp)
    sftp.__exit__ = MagicMock(return_value=False)
    remote_file = MagicMock()
    remote_file.read.return_value = b'{"host":"app01","surface":"host","algorithms":["ok"]}\n'
    remote_file.__enter__ = MagicMock(return_value=remote_file)
    remote_file.__exit__ = MagicMock(return_value=False)
    sftp.open.return_value = remote_file
    target_client.open_sftp.return_value = sftp

    # remote_collect constructs target client first, then jump client
    clients = [target_client, jump_client]
    paramiko_mod = MagicMock()
    paramiko_mod.SSHClient = MagicMock(side_effect=lambda *a, **k: clients.pop(0))
    paramiko_mod.AutoAddPolicy = MagicMock(return_value=object())

    fake_collectors = tmp_path / "collectors"
    (fake_collectors / "unix").mkdir(parents=True)
    (fake_collectors / "unix" / "collect_host_crypto.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr("pqdisco.remote_collect.collectors_dir", lambda: fake_collectors)

    with patch.dict(sys.modules, {"paramiko": paramiko_mod}):
        path = _collect_ssh_device(device, profile, out_raw, "acme")
    assert path.is_file(), path
    text = path.read_text(encoding="utf-8")
    assert "ssh_connection_failed" not in text and "missing_" not in text, text
    transport.open_channel.assert_called()
    assert target_client.connect.call_args.kwargs.get("sock") is channel


def test_remote_winrm_via_jump_tunnels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("WINRM_USER", "svc")
    monkeypatch.setenv("WINRM_PASSWORD", "secret")
    out_raw = tmp_path / "raw"
    device = {
        "name": "dc01",
        "ip": "192.0.2.10",
        "collection": "remote_winrm",
        "via_jump": "bastion.example",
        "username": "svc",
    }
    profile = {"customer": {"id": "acme"}}

    session = MagicMock()
    result = MagicMock()
    result.status_code = 0
    result.std_out = b'{"host":"dc01","surface":"host","algorithms":["ok"]}\n'
    result.std_err = b""
    session.run_ps.return_value = result
    winrm_mod = MagicMock()
    winrm_mod.Session.return_value = session

    import contextlib

    @contextlib.contextmanager
    def fake_forward(jump, target_host, target_port, *, timeout=30.0, **_kw):
        assert jump["host"] == "bastion.example"
        assert target_host == "192.0.2.10"
        assert target_port == 5985
        yield ("127.0.0.1", 18000)

    monkeypatch.setattr(
        "pqdisco.remote_collect.collectors_dir",
        lambda: tmp_path / "missing_collectors",
    )
    with (
        patch.dict(sys.modules, {"winrm": winrm_mod}),
        patch("pqdisco.remote_collect.jump_local_forward", fake_forward),
    ):
        path = _collect_winrm_device(device, profile, out_raw, "acme")
    text = path.read_text(encoding="utf-8")
    assert "via_jump_ignored_for_winrm" not in text
    assert "winrm_via_ssh_tunnel" in text
    assert "bastion.example" in text
    endpoint = winrm_mod.Session.call_args.args[0]
    assert endpoint.startswith("http://127.0.0.1:18000/")


def test_remote_winrm_via_jump_missing_jump_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("WINRM_USER", "svc")
    monkeypatch.setenv("WINRM_PASSWORD", "secret")
    out_raw = tmp_path / "raw"
    device = {
        "name": "dc01",
        "ip": "192.0.2.10",
        "collection": "remote_winrm",
        "via_jump": True,
        "username": "svc",
    }
    profile = {"customer": {"id": "acme"}}
    winrm_mod = MagicMock()
    with patch.dict(sys.modules, {"winrm": winrm_mod}):
        path = _collect_winrm_device(device, profile, out_raw, "acme")
    text = path.read_text(encoding="utf-8")
    assert "missing_jump_host" in text
    winrm_mod.Session.assert_not_called()


def test_remote_winrm_via_jump_https_ignores_cert(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("WINRM_USER", "svc")
    monkeypatch.setenv("WINRM_PASSWORD", "secret")
    out_raw = tmp_path / "raw"
    device = {
        "name": "dc01",
        "ip": "192.0.2.10",
        "collection": "remote_winrm",
        "via_jump": "bastion.example",
        "winrm_use_https": True,
        "username": "svc",
    }
    profile = {"customer": {"id": "acme"}}

    session = MagicMock()
    result = MagicMock()
    result.status_code = 0
    result.std_out = b'{"host":"dc01","surface":"host","algorithms":["ok"]}\n'
    result.std_err = b""
    session.run_ps.return_value = result
    winrm_mod = MagicMock()
    winrm_mod.Session.return_value = session

    import contextlib

    @contextlib.contextmanager
    def fake_forward(jump, target_host, target_port, *, timeout=30.0, **_kw):
        assert target_port == 5986
        yield ("127.0.0.1", 18006)

    monkeypatch.setattr(
        "pqdisco.remote_collect.collectors_dir",
        lambda: tmp_path / "missing_collectors",
    )
    with (
        patch.dict(sys.modules, {"winrm": winrm_mod}),
        patch("pqdisco.remote_collect.jump_local_forward", fake_forward),
    ):
        path = _collect_winrm_device(device, profile, out_raw, "acme")
    assert path.is_file()
    endpoint = winrm_mod.Session.call_args.args[0]
    assert endpoint == "https://127.0.0.1:18006/wsman"
    kwargs = winrm_mod.Session.call_args.kwargs
    assert kwargs.get("server_cert_validation") == "ignore"
