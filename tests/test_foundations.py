"""Phase 0 foundations: atomic writes, stable rule keys, findings history, run-id base."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import yaml

from pqdisco.fsutil import atomic_write_json, atomic_write_yaml, path_lock
from pqdisco.schema import finding_rule_key, make_finding, primary_rule_id


def test_atomic_write_yaml_replaces_without_temp_leftovers(tmp_path: Path) -> None:
    dest = tmp_path / "sub" / "doc.yaml"
    atomic_write_yaml(dest, {"a": 1})
    with path_lock(dest):
        atomic_write_yaml(dest, {"a": 2, "b": ["x"]})
    assert yaml.safe_load(dest.read_text(encoding="utf-8")) == {"a": 2, "b": ["x"]}
    assert [p.name for p in dest.parent.iterdir() if not p.name.endswith(".lock")] == ["doc.yaml"]


def test_atomic_write_json(tmp_path: Path) -> None:
    dest = atomic_write_json(tmp_path / "x.json", {"k": [1, 2]})
    assert json.loads(dest.read_text(encoding="utf-8")) == {"k": [1, 2]}


def test_finding_rule_key_stable_for_unsupported_despite_token_changes() -> None:
    a = make_finding(host="fw1", surface="vendor", algorithms=["cisco-9.16"])
    b = make_finding(host="fw1", surface="vendor", algorithms=["cisco-9.16", "asa", "IKEv2"])
    for f in (a, b):
        f["unsupported_equipment"] = {"id": "cisco_asa_pre_9_18"}
        f["matched_rules"] = ["unsupported:cisco_asa_pre_9_18"]
    assert a["asset_id"] != b["asset_id"]
    assert finding_rule_key(a) == finding_rule_key(b)
    assert primary_rule_id(a) == "unsupported:cisco_asa_pre_9_18"


def test_finding_rule_key_distinguishes_rules_on_same_asset() -> None:
    f = make_finding(host="web1", surface="tls", algorithms=["TLSv1.0"], key="443")
    f["matched_rules"] = ["legacy_tls"]
    g = dict(f, matched_rules=["eddsa"])
    assert finding_rule_key(f) != finding_rule_key(g)
    assert finding_rule_key(f) == finding_rule_key(dict(f))


def test_cmd_score_writes_findings_history_and_uses_raw_base(tmp_path: Path, monkeypatch) -> None:
    from pqdisco import cli

    base = tmp_path / "custom_out"
    raw = base / "raw"
    raw.mkdir(parents=True)
    f = make_finding(host="h1", surface="tls", algorithms=["TLSv1.0"], collector="t", customer_id="acme")
    (raw / "network_probes_acme.jsonl").write_text(json.dumps(f) + "\n", encoding="utf-8")
    seen: dict[str, Path] = {}

    import pqdisco.run_manifest as rm

    orig = rm.resolve_engagement_run_id

    def spy(out_base, cid, rid=None):
        seen["base"] = Path(out_base)
        return orig(out_base, cid, rid)

    monkeypatch.setattr(rm, "resolve_engagement_run_id", spy)
    out = base / "scored" / "acme"
    rc = cli.cmd_score(
        argparse.Namespace(input=str(raw), rules=None, out=str(out), customer="acme", run_id="r-001")
    )
    assert rc == 0
    assert seen["base"] == base
    hist = out / "history" / "r-001_findings.json"
    assert hist.exists()
    rows = json.loads(hist.read_text(encoding="utf-8"))
    assert rows and rows[0]["posture"] == "remove"
