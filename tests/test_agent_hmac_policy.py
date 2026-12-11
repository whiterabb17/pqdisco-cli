"""Agent pack HMAC policy (profile agent.require_hmac + ingest fail-closed)."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqdisco.agent_ops import (
    AgentIngestError,
    build_agent_evidence_zip,
    ingest_agent_pack,
    profile_agent_require_hmac,
    resolve_agent_require_hmac,
)
from pqdisco.schema import dumps_jsonl, make_finding


def _raw_file(tmp_path: Path) -> Path:
    raw = tmp_path / "unix_host_acme.jsonl"
    raw.write_text(
        dumps_jsonl(
            [
                make_finding(
                    host="dc01",
                    surface="host",
                    algorithms=["unix_inventory_complete"],
                    collector="unix.collect_host_crypto",
                    customer_id="acme",
                    run_id="20260101T000000Z-hmac0001",
                )
            ]
        ),
        encoding="utf-8",
    )
    return raw


def test_profile_defaults_require_hmac_when_agent_collection():
    profile = {
        "customer": {"id": "acme"},
        "devices": [{"name": "dc01", "host_id": "dc01", "collection": "agent"}],
    }
    assert profile_agent_require_hmac(profile) is True
    assert resolve_agent_require_hmac(profile) is True


def test_profile_agent_require_hmac_explicit_false():
    profile = {
        "customer": {"id": "acme"},
        "devices": [{"name": "dc01", "host_id": "dc01", "collection": "agent"}],
        "agent": {"require_hmac": False},
    }
    assert profile_agent_require_hmac(profile) is False


def test_ingest_fails_closed_without_hmac_when_required(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("AGENT_HMAC_KEY", raising=False)
    out_base = tmp_path / "out"
    run_id = "20260101T000000Z-hmac0002"
    pack = tmp_path / "unsigned.zip"
    build_agent_evidence_zip(
        pack,
        customer_id="acme",
        run_id=run_id,
        host_id="dc01",
        raw_files=[_raw_file(tmp_path)],
    )
    with pytest.raises(AgentIngestError, match="AGENT_HMAC_KEY"):
        ingest_agent_pack(pack, out_base, require_hmac=True)


def test_ingest_accepts_valid_hmac_when_required(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AGENT_HMAC_KEY", "unit-test-secret")
    out_base = tmp_path / "out"
    run_id = "20260101T000000Z-hmac0003"
    pack = tmp_path / "signed.zip"
    build_agent_evidence_zip(
        pack,
        customer_id="acme",
        run_id=run_id,
        host_id="dc01",
        raw_files=[_raw_file(tmp_path)],
    )
    result = ingest_agent_pack(pack, out_base, require_hmac=True)
    assert result.host_id == "dc01"


def test_allow_unsigned_agents_bypasses_require_hmac(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("AGENT_HMAC_KEY", raising=False)
    out_base = tmp_path / "out"
    run_id = "20260101T000000Z-hmac0004"
    pack = tmp_path / "unsigned.zip"
    build_agent_evidence_zip(
        pack,
        customer_id="acme",
        run_id=run_id,
        host_id="dc01",
        raw_files=[_raw_file(tmp_path)],
    )
    result = ingest_agent_pack(
        pack,
        out_base,
        require_hmac=True,
        allow_unsigned_agents=True,
    )
    assert result.run_id == run_id


def test_settings_agent_require_hmac_override():
    profile = {"customer": {"id": "acme"}, "devices": []}
    settings = {"agent": {"require_hmac": True}}
    assert resolve_agent_require_hmac(profile, settings=settings) is True


def test_ingest_hmac_required_ignores_require_checksum_false(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("AGENT_HMAC_KEY", raising=False)
    out_base = tmp_path / "out"
    run_id = "20260101T000000Z-hmac0005"
    pack = tmp_path / "unsigned.zip"
    build_agent_evidence_zip(
        pack,
        customer_id="acme",
        run_id=run_id,
        host_id="dc01",
        raw_files=[_raw_file(tmp_path)],
    )
    with pytest.raises(AgentIngestError, match="AGENT_HMAC_KEY|SHA256SUMS"):
        ingest_agent_pack(
            pack,
            out_base,
            require_checksum=False,
            require_hmac=True,
        )