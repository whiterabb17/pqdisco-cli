"""Phase 1 contract tests: schema, manifests, evidence packs, history."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from pqdisco.run_manifest import (
    REQUIRED_FINDING_FIELDS,
    annotate_findings,
    build_manifest,
    finalize_run,
    new_run_id,
    sha256_file,
    snapshot_readiness,
    validate_finding_contract,
    write_evidence_zip,
    write_manifest,
)
from pqdisco.schema import CONTRACT_FIELDS, make_finding


def test_new_run_id_unique():
    a = new_run_id()
    b = new_run_id()
    assert a != b
    assert "T" in a and "-" in a


def test_make_finding_contract_fields():
    f = make_finding(
        host="web01",
        surface="tls",
        algorithms=["TLS_AES_256_GCM_SHA384"],
        collector="test",
        customer_id="acme",
        run_id="run-1",
    )
    for field in CONTRACT_FIELDS:
        assert field in f, f"missing {field}"
    assert f["host_id"] == "web01"
    assert f["algorithm_or_protocol"]
    assert validate_finding_contract(f) == []


def test_annotate_findings_fills_contract(tmp_path: Path):
    raw = [{"asset_id": "x", "host": "h1", "surface": "ssh", "algorithms": ["ssh-ed25519"]}]
    out = annotate_findings(raw, run_id="r1", customer_id="cust1")
    assert out[0]["run_id"] == "r1"
    assert out[0]["customer_id"] == "cust1"
    assert out[0]["confidence"] == 0.8
    for field in REQUIRED_FINDING_FIELDS:
        assert field in out[0]


def test_manifest_and_evidence_zip(tmp_path: Path):
    raw = tmp_path / "raw"
    raw.mkdir()
    f1 = raw / "network_probes_acme.jsonl"
    f1.write_text(
        json.dumps(
            make_finding(host="a", surface="tls", algorithms=["TLSv1.2"], collector="probe")
        )
        + "\n",
        encoding="utf-8",
    )
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text("customer:\n  id: acme\nauthorization:\n  confirmed: true\n  ticket: T-1\n", encoding="utf-8")
    profile = {"customer": {"id": "acme"}, "authorization": {"confirmed": True, "ticket": "T-1"}}
    run_id = "20260101T000000Z-deadbeef"
    manifest = build_manifest(
        run_id=run_id,
        customer_id="acme",
        profile_path=profile_path,
        profile=profile,
        raw_files=[f1],
        collectors=["probe"],
    )
    assert manifest["file_count"] == 1
    assert manifest["files"][0]["sha256"] == sha256_file(f1)
    assert manifest["authorization_ticket"] == "T-1"
    mpath = write_manifest(tmp_path, run_id, manifest)
    assert mpath.exists()
    zpath = write_evidence_zip(
        tmp_path,
        run_id,
        raw_files=[f1],
        profile_path=profile_path,
        manifest_path=mpath,
    )
    assert zpath.exists()
    with zipfile.ZipFile(zpath) as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names
        assert "SHA256SUMS" in names
        assert any(n.startswith("raw/") for n in names)
        assert any(n.startswith("profile/") for n in names)


def test_finalize_run_and_history(tmp_path: Path):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "windows_host_demo.jsonl").write_text("{}\n", encoding="utf-8")
    report = tmp_path / "report" / "demo"
    report.mkdir(parents=True)
    readiness = {"rag": "Amber", "run_id": "will-overwrite"}
    (report / "readiness.json").write_text(json.dumps(readiness), encoding="utf-8")
    profile = {"customer": {"id": "demo"}, "authorization": {"confirmed": True}}
    run_id = new_run_id()
    arts = finalize_run(
        out_base=tmp_path,
        run_id=run_id,
        customer_id="demo",
        profile_path=None,
        profile=profile,
        collectors=["collect"],
        report_dir=report,
        readiness={"rag": "Green", "counts": {}},
    )
    assert arts["manifest"].exists()
    assert arts["evidence_zip"].exists()
    assert arts["readiness_history"].exists()
    assert run_id in arts["readiness_history"].name
    data = json.loads(arts["readiness_history"].read_text(encoding="utf-8"))
    assert data["rag"] == "Green"
    assert data["run_id"] == run_id


def test_snapshot_readiness_standalone(tmp_path: Path):
    report = tmp_path / "report"
    report.mkdir()
    (report / "readiness.json").write_text(json.dumps({"rag": "Red"}), encoding="utf-8")
    snap = snapshot_readiness(report, "run-xyz")
    assert snap is not None
    assert snap.name == "run-xyz_readiness.json"
