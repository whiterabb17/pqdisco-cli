"""Regression tests for Bugbot findings (path jail, multi-host ingest, run_id)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from pqdisco.agent_ops import AgentIngestError, build_agent_evidence_zip, ingest_agent_pack
from pqdisco.merge import belongs_to_customer, customer_id_from_filename
from pqdisco.run_manifest import run_dir, sanitize_path_id
from pqdisco.schema import dumps_jsonl, make_finding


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


def test_ingest_rejects_traversal_run_id(tmp_path: Path):
    out_base = tmp_path / "out"
    raw = tmp_path / "unix_host_acme.jsonl"
    raw.write_text(
        dumps_jsonl(
            [make_finding(host="h", surface="host", algorithms=["x"], collector="t", customer_id="acme")]
        ),
        encoding="utf-8",
    )
    pack = tmp_path / "evil.zip"
    build_agent_evidence_zip(
        pack,
        customer_id="acme",
        run_id="ok-run-1",
        host_id="host1",
        raw_files=[raw],
    )
    # Rewrite manifest with traversal run_id
    with zipfile.ZipFile(pack, "r") as zf:
        names = zf.namelist()
        contents = {n: zf.read(n) for n in names}
    manifest = json.loads(contents["manifest.json"])
    manifest["run_id"] = "../../pwn"
    contents["manifest.json"] = json.dumps(manifest).encode("utf-8")
    # Rebuild checksums loosely: disable require_checksum for this path-id test
    evil = tmp_path / "evil2.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        for n, data in contents.items():
            if n == "SHA256SUMS":
                continue
            zf.writestr(n, data)
    with pytest.raises(AgentIngestError):
        ingest_agent_pack(evil, out_base, require_checksum=False)


def test_multi_host_ingest_keeps_both(tmp_path: Path):
    out_base = tmp_path / "out"
    run_id = "20260101T000000Z-multi01"

    def pack_for(host: str, algo: str) -> Path:
        raw = tmp_path / f"unix_host_acme__{host}.jsonl"
        raw.write_text(
            dumps_jsonl(
                [
                    make_finding(
                        host=host,
                        surface="host",
                        algorithms=[algo],
                        collector="unix.collect_host_crypto",
                        customer_id="acme",
                        run_id=run_id,
                        host_id=host,
                    )
                ]
            ),
            encoding="utf-8",
        )
        z = tmp_path / f"{host}.zip"
        build_agent_evidence_zip(
            z, customer_id="acme", run_id=run_id, host_id=host, raw_files=[raw]
        )
        return z

    r1 = ingest_agent_pack(pack_for("dc01", "host_a"), out_base)
    r2 = ingest_agent_pack(pack_for("app01", "host_b"), out_base)
    names = {p.name for p in (out_base / "raw").iterdir() if p.is_file()}
    assert any("dc01" in n for n in names)
    assert any("app01" in n for n in names)
    assert len(r1.raw_paths) == 1 and len(r2.raw_paths) == 1
    assert r1.raw_paths[0].name != r2.raw_paths[0].name
    assert belongs_to_customer(r1.raw_paths[0].name, "acme")
    assert belongs_to_customer(r2.raw_paths[0].name, "acme")
    assert customer_id_from_filename(r1.raw_paths[0].name) == "acme"


def test_legacy_agent_name_remapped_on_ingest(tmp_path: Path):
    out_base = tmp_path / "out"
    run_id = "20260101T000000Z-legacy1"
    raw = tmp_path / "unix_host_acme.jsonl"
    raw.write_text("{}\n", encoding="utf-8")
    pack = tmp_path / "legacy.zip"
    build_agent_evidence_zip(
        pack, customer_id="acme", run_id=run_id, host_id="web01", raw_files=[raw]
    )
    result = ingest_agent_pack(pack, out_base)
    assert result.raw_paths[0].name == "unix_host_acme__web01.jsonl"
