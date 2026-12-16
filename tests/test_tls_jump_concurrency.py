"""Jump proxy, concurrency, and testssl helpers (mocked — no live network)."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_COLLECTOR = collectors_dir() / "network"
if str(_COLLECTOR) not in sys.path:
    sys.path.insert(0, str(_COLLECTOR))

from tls_ssh_probe import (  # noqa: E402
    parse_jump_host,
    parse_testssl_json,
    profile_concurrency,
    probe_ssh,
    probe_tls,
    resolve_jump_for_target,
    run_from_profile,
    target_via_jump,
)
from pqdisco.doctor import DoctorReport, check_external_tools  # noqa: E402


def test_parse_jump_host_dict_and_string():
    p = {
        "probes": {"jump_host": {"host": "bastion.example", "port": 2222, "user": "audit"}},
    }
    assert parse_jump_host(p) == {
        "host": "bastion.example",
        "port": 2222,
        "user": "audit",
    }
    assert parse_jump_host({"ssh_jump_host": "jump:2200"}) == {"host": "jump", "port": 2200}


def test_profile_concurrency_default_and_cap():
    assert profile_concurrency({}) == 8
    assert profile_concurrency({"probes": {"concurrency": 64}}) == 32
    assert profile_concurrency({"probes": {"concurrency": 0}}) == 1


def test_parse_testssl_json_extracts_protocols_and_ciphers():
    payload = {
        "scanResult": [
            {
                "id": "protocols",
                "finding": "TLS 1.2 offered, TLS 1.3 offered, TLS 1.0 not offered",
            },
            {
                "id": "cipher-TLS1_2",
                "finding": "ECDHE-RSA-AES128-GCM-SHA256 offered",
            },
        ]
    }
    algorithms, ev = parse_testssl_json(payload)
    assert "TLSv1.2" in algorithms
    assert "TLSv1.3" in algorithms
    assert "TLSv1.0" not in algorithms
    assert ev.get("testssl_protocols_finding")
    assert "ECDHE-RSA-AES128-GCM-SHA256" in ev.get("cipher_suites", [])


def test_run_from_profile_concurrent_order_preserved(monkeypatch):
    """Concurrent probes may finish in any order; returned findings stay profile-sorted."""
    calls: list[str] = []

    def fake_tls(host, port=443, **kwargs):
        calls.append(f"tls:{host}:{port}")
        return {
            "host": host,
            "surface": "tls",
            "key": f"{host}:{port}",
            "algorithms": [],
            "evidence": {},
            "collector": "network.tls_ssh_probe",
        }

    def fake_ssh(host, port=22, **kwargs):
        calls.append(f"ssh:{host}:{port}")
        return {
            "host": host,
            "surface": "ssh",
            "key": f"ssh:{host}:{port}",
            "algorithms": [],
            "evidence": {},
            "collector": "network.tls_ssh_probe",
        }

    def fake_caps(jump_host=None):
        return {
            "host": jump_host or "localhost",
            "surface": "ssh",
            "key": "ssh-client",
            "algorithms": [],
            "evidence": {},
            "collector": "network.tls_ssh_probe",
        }

    monkeypatch.setattr("tls_ssh_probe.probe_tls", fake_tls)
    monkeypatch.setattr("tls_ssh_probe.probe_ssh", fake_ssh)
    monkeypatch.setattr("tls_ssh_probe.probe_ssh_client_capabilities", fake_caps)

    profile = {
        "probes": {"concurrency": 4},
        "tls_targets": [
            {"host": "10.0.0.2", "port": 443},
            {"host": "10.0.0.3", "port": 8443},
        ],
        "ssh_targets": [{"host": "10.0.0.2", "port": 22}],
    }
    findings = run_from_profile(profile, depth="standard")
    assert set(calls) == {
        "tls:10.0.0.2:443",
        "tls:10.0.0.3:8443",
        "ssh:10.0.0.2:22",
    }
    # ssh-client first, then TLS targets in profile order, then SSH targets.
    keys = [f.get("key") for f in findings]
    assert keys == ["ssh-client", "10.0.0.2:443", "10.0.0.3:8443", "ssh:10.0.0.2:22"]


@patch("tls_ssh_probe._tls_connect_address")
@patch("tls_ssh_probe.probe_tls_stdlib_multi")
@patch("tls_ssh_probe._paramiko_importable", return_value=True)
def test_probe_tls_via_jump_adds_route_evidence(mock_paramiko, mock_stdlib, mock_tunnel):
    mock_tunnel.return_value.__enter__.return_value = ("127.0.0.1", 54321)
    mock_tunnel.return_value.__exit__.return_value = None
    mock_stdlib.return_value = {
        "host": "10.1.1.5",
        "surface": "tls",
        "algorithms": ["TLSv1.2"],
        "evidence": {"probe_method": "stdlib_multi"},
        "collector": "network.tls_ssh_probe",
        "key": "10.1.1.5:443",
    }
    jump = {"host": "bastion", "port": 22, "user": "u"}
    finding = probe_tls(
        "10.1.1.5",
        443,
        depth="standard",
        jump_config=jump,
        via_jump=True,
    )
    mock_stdlib.assert_called_once()
    assert mock_stdlib.call_args.kwargs["connect_host"] == "127.0.0.1"
    assert mock_stdlib.call_args.kwargs["connect_port"] == 54321
    ev = finding["evidence"]
    assert ev["via_jump"] is True
    assert ev["target_host"] == "10.1.1.5"
    assert ev["jump_host"] == "u@bastion:22"


@patch("tls_ssh_probe._jump_ssh_sock")
@patch("tls_ssh_probe.probe_ssh_paramiko")
@patch("tls_ssh_probe._paramiko_importable", return_value=True)
def test_probe_ssh_jump_uses_paramiko_sock(mock_importable, mock_paramiko, mock_jump_sock):
    mock_sock = MagicMock()
    mock_jump_sock.return_value.__enter__.return_value = (mock_sock, MagicMock())
    mock_jump_sock.return_value.__exit__.return_value = None
    mock_paramiko.return_value = {
        "host": "10.2.0.1",
        "surface": "ssh",
        "algorithms": ["ssh-ed25519"],
        "evidence": {"probe_method": "paramiko"},
        "collector": "network.tls_ssh_probe",
        "key": "ssh:10.2.0.1:22",
    }
    finding = probe_ssh(
        "10.2.0.1",
        22,
        depth="deep",
        jump_config={"host": "jump"},
        via_jump=True,
    )
    mock_paramiko.assert_called_once()
    assert mock_paramiko.call_args.kwargs["sock"] is mock_sock
    assert finding["evidence"]["via_jump"] is True


def test_doctor_warns_jump_host_without_paramiko(monkeypatch):
    monkeypatch.setattr("pqdisco.doctor._resolve_paramiko", lambda: None)
    monkeypatch.setattr("pqdisco.doctor._resolve_sslyze", lambda: ("module", "sslyze"))
    monkeypatch.setattr("pqdisco.doctor._resolve_testssl", lambda _p: None)
    monkeypatch.setattr("pqdisco.doctor._resolve_acdi", lambda _p: None)

    report = DoctorReport()
    profile = {
        "probes": {"jump_host": {"host": "bastion"}},
        "tls_targets": [{"host": "1.2.3.4"}],
    }
    check_external_tools(report, profile)
    by_name = report.by_name()
    assert "probe:jump_host" in by_name
    assert by_name["probe:jump_host"].status == "warn"


def test_string_via_jump_enables_routing_and_resolves_host():
    target = {"host": "10.0.0.5", "via_jump": "bastion.acme.example"}
    assert target_via_jump(target, {}) is True
    assert resolve_jump_for_target(target, {}) == {
        "host": "bastion.acme.example",
        "port": 22,
    }
    # Profile jump_host wins over device hint
    profile = {"probes": {"jump_host": {"host": "primary-jump", "port": 2222}}}
    assert resolve_jump_for_target(target, profile) == {
        "host": "primary-jump",
        "port": 2222,
    }