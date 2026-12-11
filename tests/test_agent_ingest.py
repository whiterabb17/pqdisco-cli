"""Phase 7 agent evidence pack ingest."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from pqdisco.agent_ops import (
    AgentIngestError,
    build_agent_evidence_zip,
    ingest_agent_pack,
    load_ingested_agent_hosts,
)
from pqdisco.schema import dumps_jsonl, make_finding


def _minimal_raw(tmp_path: Path) -> Path:
    raw = tmp_path / "unix_host_acme.jsonl"
    raw.write_text(
        dumps_jsonl(
            [
                make_finding(
                    host="app01",
                    surface="host",
                    algorithms=["unix_inventory_complete"],
                    collector="unix.collect_host_crypto",
                    customer_id="acme",
                    run_id="20260101T000000Z-test0001",
                )
            ]
        ),
        encoding="utf-8",
    )
    return raw


def test_ingest_agent_pack_extracts_raw(tmp_path: Path):
    out_base = tmp_path / "out"
    run_id = "20260101T000000Z-test0001"
    raw = _minimal_raw(tmp_path)
    pack = tmp_path / "evidence.zip"
    build_agent_evidence_zip(
        pack,
        customer_id="acme",
        run_id=run_id,
        host_id="app01",
        raw_files=[raw],
    )
    result = ingest_agent_pack(pack, out_base)
    assert result.host_id == "app01"
    assert result.run_id == run_id
    assert len(result.raw_paths) == 1
    # Legacy customer-only basename is remapped to host-scoped name on ingest
    assert result.raw_paths[0].name == "unix_host_acme__app01.jsonl"
    assert result.raw_paths[0].is_file()
    assert load_ingested_agent_hosts(out_base, run_id, "acme") == {"app01"}


def test_ingest_rejects_corrupt_checksum(tmp_path: Path):
    out_base = tmp_path / "out"
    run_id = "20260101T000000Z-test0002"
    raw = _minimal_raw(tmp_path)
    pack = tmp_path / "bad.zip"
    build_agent_evidence_zip(
        pack,
        customer_id="acme",
        run_id=run_id,
        host_id="app01",
        raw_files=[raw],
    )
    with zipfile.ZipFile(pack, "a") as zf:
        zf.writestr("raw/unix_host_acme.jsonl", b"tampered\n")

    with pytest.raises(AgentIngestError, match="checksum mismatch"):
        ingest_agent_pack(pack, out_base)