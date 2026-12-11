"""Unit tests for deep TLS/SSH probe helpers (no live network)."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_COLLECTOR = collectors_dir() / "network"
if str(_COLLECTOR) not in sys.path:
    sys.path.insert(0, str(_COLLECTOR))

from tls_ssh_probe import (  # noqa: E402
    CONFIDENCE_BANNER,
    CONFIDENCE_DEEP,
    CONFIDENCE_STDLIB,
    append_tls_version_token,
    is_pq_hybrid_name,
    normalize_tls_version_token,
    parse_sslyze_evidence,
    pq_hybrid_tokens_from_names,
    probe_ssh_banner,
    resolve_probe_depth,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("TLSv1", "TLSv1.0"),
        ("TLSv1.0", "TLSv1.0"),
        ("TLS 1.0", "TLSv1.0"),
        ("TLSv1.3", "TLSv1.3"),
        ("TLS 1.3", "TLSv1.3"),
        ("TLSv1.2", "TLSv1.2"),
        (None, None),
        ("", None),
    ],
)
def test_normalize_tls_version_token_exact(raw, expected):
    assert normalize_tls_version_token(raw) == expected


def test_tlsv13_does_not_normalize_to_tlsv10():
    algorithms: list[str] = []
    append_tls_version_token(algorithms, "TLSv1.3")
    assert algorithms == ["TLSv1.3"]
    assert "TLSv1.0" not in algorithms


def test_append_tls_version_avoids_duplicate_tokens():
    algorithms = ["TLSv1.3"]
    append_tls_version_token(algorithms, "TLS 1.3")
    assert algorithms == ["TLSv1.3"]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("X25519MLKEM768", True),
        ("TLS_AES_256_GCM_SHA384", False),
        ("sntrup761x25519-sha512@openssh.com", False),
        ("ecdh-sha2-nistp384", False),
        ("SecP256r1MLKEM768", True),
        ("curve25519-sha256", False),
        ("Kyber768", True),
    ],
)
def test_is_pq_hybrid_name(name, expected):
    assert is_pq_hybrid_name(name) is expected


def test_pq_hybrid_tokens_from_names_dedupes():
    names = ["X25519MLKEM768", "TLSv1.3", "X25519MLKEM768", "AES128-GCM"]
    assert pq_hybrid_tokens_from_names(names) == ["X25519MLKEM768"]


def test_parse_sslyze_evidence_mocked():
    evidence = {
        "cipher_suites": ["TLS_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
        "tls_versions_supported": ["TLS 1.2", "TLS 1.3"],
        "supported_groups": ["X25519", "X25519MLKEM768"],
        "negotiated_tls_version": "TLSv1.3",
        "negotiated_cipher": "TLS_AES_256_GCM_SHA384",
        "alpn": "h2",
        "cert_chain_summary": [{"subject": "CN=test", "sha256": "abc"}],
    }
    algorithms, out = parse_sslyze_evidence(evidence)
    assert out["alpn"] == evidence["alpn"]
    assert "TLSv1.3" in algorithms
    assert "TLSv1.2" in algorithms
    assert "X25519MLKEM768" in algorithms
    assert "TLS_AES_256_GCM_SHA384" in algorithms
    assert "TLSv1.0" not in algorithms


def test_resolve_probe_depth_defaults():
    assert resolve_probe_depth(None, deep_tools_ok=True) == "deep"
    assert resolve_probe_depth(None, deep_tools_ok=False) == "standard"
    assert resolve_probe_depth("standard", deep_tools_ok=True) == "standard"


def test_probe_ssh_banner_parses_mocked_socket(monkeypatch):
    banner = b"SSH-2.0-OpenSSH_9.0\r\n"

    class FakeSock:
        def __init__(self):
            self._sent = False
            self._recv_count = 0

        def recv(self, n):
            self._recv_count += 1
            if self._recv_count == 1:
                return banner
            return b""

        def sendall(self, data):
            self._sent = True

        def settimeout(self, _t):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(
        "tls_ssh_probe.socket.create_connection",
        lambda *a, **k: FakeSock(),
    )
    finding = probe_ssh_banner("example.test", port=22, timeout=1.0)
    assert finding["surface"] == "ssh"
    assert finding["confidence"] == CONFIDENCE_BANNER
    assert finding["evidence"]["probe_method"] == "banner"
    assert "OpenSSH" in finding["algorithms"]


def test_confidence_constants():
    assert CONFIDENCE_DEEP > CONFIDENCE_STDLIB > CONFIDENCE_BANNER