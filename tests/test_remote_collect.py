"""Remote WinRM/SSH collection (mocked optional deps)."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from pqdisco.remote_collect import _customer_id, collect_remote_devices
from pqdisco.schema import dumps_jsonl, loads_jsonl, make_finding


def test_customer_id_sanitized_for_powershell_safety():
    # Metacharacters / path separators must not survive into remote PS args
    cid = _customer_id({"customer": {"id": "acme'; rm -rf /"}})
    assert ";" not in cid
    assert "'" not in cid
    assert " " not in cid or cid == "customer"
    assert cid  # non-empty fallback


def _profile_winrm() -> dict:
    return {
        "customer": {"id": "acme"},
        "devices": [
            {
                "name": "dc01",
                "ip": "192.0.2.10",
                "collection": "remote_winrm",
                "role": "windows_server",
            }
        ],
    }


def _profile_ssh() -> dict:
    return {
        "customer": {"id": "acme"},
        "devices": [
            {
                "name": "app01",
                "ip": "192.0.2.40",
                "collection": "remote_ssh",
                "role": "linux_server",
            }
        ],
    }


def test_collect_remote_winrm_missing_pywinrm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    out_raw = tmp_path / "raw"
    monkeypatch.setenv("WINRM_USER", "admin")
    monkeypatch.setenv("WINRM_PASSWORD", "secret")
    with patch.dict("sys.modules", {"winrm": None}):
        paths = collect_remote_devices(_profile_winrm(), out_raw)
    assert len(paths) == 1
    findings = loads_jsonl(paths[0].read_text(encoding="utf-8"))
    assert findings[0]["algorithms"] == ["collector_error"]
    assert findings[0]["evidence"].get("missing_winrm") is True
    assert paths[0].name == "windows_host_acme__dc01.jsonl"


def test_collect_remote_winrm_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    out_raw = tmp_path / "raw"
    monkeypatch.setenv("WINRM_USER", "admin")
    monkeypatch.setenv("WINRM_PASSWORD", "secret")
    fake_finding = make_finding(
        host="dc01",
        surface="host",
        algorithms=["winrm_ok"],
        collector="windows",
        customer_id="acme",
    )
    fake_out = dumps_jsonl([fake_finding])
    mock_session = MagicMock()
    mock_session.run_ps.return_value = SimpleNamespace(status_code=0, std_out=fake_out.encode(), std_err=b"")

    fake_winrm = MagicMock()
    fake_winrm.Session.return_value = mock_session

    collectors = collectors_dir()
    with patch.dict("sys.modules", {"winrm": fake_winrm}):
        with patch("pqdisco.remote_collect.collectors_dir", return_value=collectors):
            paths = collect_remote_devices(_profile_winrm(), out_raw)
    assert len(paths) == 1
    findings = loads_jsonl(paths[0].read_text(encoding="utf-8"))
    assert any("winrm_ok" in f.get("algorithms", []) for f in findings)


def test_collect_remote_ssh_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    out_raw = tmp_path / "raw"
    monkeypatch.setenv("SSH_USER", "root")
    monkeypatch.setenv("SSH_KEY_PATH", str(tmp_path / "id_rsa"))
    (tmp_path / "id_rsa").write_text("fake-key\n", encoding="utf-8")

    payload = dumps_jsonl(
        [
            make_finding(
                host="app01",
                surface="host",
                algorithms=["ssh_ok"],
                collector="unix.collect_host_crypto",
                customer_id="acme",
            )
        ]
    )

    mock_sftp_file = MagicMock()
    mock_sftp_file.read.return_value = payload.encode("utf-8")
    mock_sftp_cm = MagicMock()
    mock_sftp_cm.__enter__.return_value.open.return_value.__enter__.return_value = mock_sftp_file
    mock_sftp_cm.__enter__.return_value.put = MagicMock()

    mock_stdout = MagicMock()
    mock_stdout.channel.recv_exit_status.return_value = 0
    mock_stderr = MagicMock()
    mock_stderr.read.return_value = b""

    mock_client = MagicMock()
    mock_client.open_sftp.return_value = mock_sftp_cm
    mock_client.exec_command.return_value = (MagicMock(), mock_stdout, mock_stderr)

    fake_paramiko = MagicMock()
    fake_paramiko.SSHClient.return_value = mock_client
    fake_paramiko.AutoAddPolicy = MagicMock()

    collectors = collectors_dir()
    with patch.dict("sys.modules", {"paramiko": fake_paramiko}):
        with patch("pqdisco.remote_collect.collectors_dir", return_value=collectors):
            paths = collect_remote_devices(_profile_ssh(), out_raw)
    assert len(paths) == 1
    assert paths[0].name == "unix_host_acme__app01.jsonl"
    findings = loads_jsonl(paths[0].read_text(encoding="utf-8"))
    assert findings[0]["algorithms"] == ["ssh_ok"]


def test_collect_remote_ssh_missing_script_writes_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    out_raw = tmp_path / "raw"
    monkeypatch.setenv("SSH_USER", "root")
    monkeypatch.setenv("SSH_KEY_PATH", str(tmp_path / "id_rsa"))
    (tmp_path / "id_rsa").write_text("fake-key\n", encoding="utf-8")
    fake_paramiko = MagicMock()
    with patch.dict("sys.modules", {"paramiko": fake_paramiko}):
        with patch("pqdisco.remote_collect.collectors_dir", return_value=tmp_path / "empty"):
            paths = collect_remote_devices(_profile_ssh(), out_raw)
    findings = loads_jsonl(paths[0].read_text(encoding="utf-8"))
    assert findings[0]["algorithms"] == ["collector_error"]
    assert "not found" in findings[0]["evidence"]["error"]
    fake_paramiko.SSHClient.assert_not_called()


def test_collect_remote_ssh_missing_credentials_writes_error(tmp_path: Path):
    out_raw = tmp_path / "raw"
    paths = collect_remote_devices(_profile_ssh(), out_raw)
    findings = loads_jsonl(paths[0].read_text(encoding="utf-8"))
    assert findings[0]["evidence"]["error"] == "missing_ssh_credentials"