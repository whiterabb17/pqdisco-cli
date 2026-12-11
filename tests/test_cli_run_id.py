"""CLI run id resolution and strict contract scoring."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import json
from argparse import Namespace
from pathlib import Path

from pqdisco.cli import cmd_score
from pqdisco.run_manifest import resolve_engagement_run_id


def test_resolve_engagement_run_id_explicit(tmp_path: Path):
    rid = resolve_engagement_run_id(tmp_path, "acme", "20260101T120000Z-abc12345")
    assert rid == "20260101T120000Z-abc12345"


def test_resolve_engagement_run_id_from_latest_pointer(tmp_path: Path):
    runs = tmp_path / "runs"
    runs.mkdir(parents=True)
    rid = "20260101T120000Z-fromlatest"
    (runs / "latest_acme.json").write_text(
        json.dumps({"run_id": rid, "manifest": str(runs / rid / "manifest.json")}),
        encoding="utf-8",
    )
    assert resolve_engagement_run_id(tmp_path, "acme", None) == rid


def test_cmd_score_strict_contract_exit_2(tmp_path: Path, monkeypatch):
    import pqdisco.paths as paths
    import pqdisco.run_manifest as run_manifest

    root = tmp_path / "root"
    raw = root / "out" / "raw"
    raw.mkdir(parents=True)
    (raw / "windows_host_demo.jsonl").write_text("{}\n", encoding="utf-8")
    monkeypatch.setenv("PQDISCO_HOME", str(root))
    monkeypatch.setattr(
        run_manifest,
        "validate_finding_contract",
        lambda _f: ["algorithms"],
    )
    from pqdisco.paths import rules_dir

    rc = cmd_score(
        Namespace(
            input=str(raw),
            rules=str(rules_dir()),
            out=str(root / "out" / "scored"),
            customer="demo",
            run_id="20260101T000000Z-testdemo",
            strict_contract=True,
        )
    )
    assert rc == 2