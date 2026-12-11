"""End-to-end golden engagement: merge → score → customer reports (real HTML)."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import json
from pathlib import Path

import pytest

from pqdisco.customer_reports import export_customer_reports
from pqdisco.merge import merge_dir
from pqdisco.profile import RAG_AMBER, RAG_GREEN, RAG_RED, load_customer_profile
from pqdisco.run_manifest import annotate_findings
from pqdisco.score import load_rules, score_findings

FIXTURE_ROOT = Path(__file__).resolve().parent / "fixtures" / "golden_engagement"
GOLDEN_RUN_ID = "20261207T100000Z-golden01"


def test_golden_engagement_pipeline(tmp_path: Path, monkeypatch):
    import pqdisco.customer_reports as cr

    monkeypatch.setattr(
        cr,
        "export_final_pdfs",
        lambda *args, **kwargs: [],
        raising=False,
    )

    profile = load_customer_profile(FIXTURE_ROOT / "profile.yaml")
    raw_dir = FIXTURE_ROOT / "raw"
    findings = merge_dir(raw_dir, customer_id="golden-demo")
    assert len(findings) >= 6

    findings = annotate_findings(findings, run_id=GOLDEN_RUN_ID, customer_id="golden-demo")
    scored, _ = score_findings(findings, load_rules(rules_dir()))
    assert all("posture" in f for f in scored)
    assert all(f.get("run_id") == GOLDEN_RUN_ID for f in scored)

    # Confidence from collectors must survive scoring (not reset to defaults).
    conf_by_asset = {f["asset_id"]: f["confidence"] for f in findings if f.get("asset_id")}
    for f in scored:
        aid = f.get("asset_id")
        if aid in conf_by_asset:
            assert f["confidence"] == conf_by_asset[aid]

    report_dir = tmp_path / "report"
    written = export_customer_reports(
        scored,
        profile,
        report_dir,
        run_id=GOLDEN_RUN_ID,
        archive_prior=False,
    )
    names = {p.name for p in written}
    assert "executive_readiness.html" in names
    assert "technician_migration.html" in names
    assert "readiness.json" in names

    readiness = json.loads((report_dir / "readiness.json").read_text(encoding="utf-8"))
    assert readiness["rag"] in {RAG_GREEN, RAG_AMBER, RAG_RED}

    hist = report_dir / "history" / f"{GOLDEN_RUN_ID}_readiness.json"
    assert hist.is_file()
    hist_data = json.loads(hist.read_text(encoding="utf-8"))
    assert hist_data["run_id"] == GOLDEN_RUN_ID
    assert hist_data["rag"] == readiness["rag"]

    tech_md = (report_dir / "technician_migration.md").read_text(encoding="utf-8")
    assert "Engagement run manifest (summary)" in tech_md
    assert GOLDEN_RUN_ID in tech_md

    cbom_path = tmp_path / "cbom.json"
    from pqdisco.export_cbom import export_cbom

    export_cbom(scored, cbom_path)
    doc = json.loads(cbom_path.read_text(encoding="utf-8"))
    props = {p["name"]: p["value"] for p in doc["components"][0]["properties"]}
    assert props.get("pqdisco:run_id") == GOLDEN_RUN_ID
    assert "pqdisco:algorithms" in props


@pytest.mark.parametrize(
    "bad_algorithms",
    [
        [{"nested": "object"}],
        [object()],
    ],
)
def test_score_unknown_tokens_do_not_crash(bad_algorithms):
    rules = load_rules(rules_dir())
    f = {
        "host": "x",
        "surface": "tls",
        "algorithms": bad_algorithms,
        "collector": "test",
        "confidence": 0.42,
    }
    scored, _ = score_findings([f], rules)
    assert len(scored) == 1
    assert scored[0]["posture"] in {"unknown", "remove", "interim_cnsa1", "pq_hybrid", "target_cnsa2", "ok_symmetric"}
    assert scored[0]["confidence"] == 0.42