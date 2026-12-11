"""Engage dry-run rehearsal: manifest + run_id without network probes."""

from __future__ import annotations

import json
from pathlib import Path

from pqdisco.cli import build_parser


def test_engage_dry_run_creates_manifest_and_run(tmp_path: Path):
    profile = tmp_path / "profiles" / "rehearsal-client.yaml"
    profile.parent.mkdir(parents=True)
    profile.write_text(
        """
customer:
  id: rehearsal-client
  name: Rehearsal Client
authorization:
  confirmed: true
  ticket: TEST-REHERSAL
devices: []
""".strip()
        + "\n",
        encoding="utf-8",
    )

    out_base = tmp_path / "out"
    out_base.mkdir()
    run_id = "20261207T120000Z-dryrun01"

    parser = build_parser()
    args = parser.parse_args(
        [
            "engage",
            "--profile",
            str(profile),
            "--out",
            str(out_base),
            "--dry-run",
            "--skip-doctor",
            "--run-id",
            run_id,
        ]
    )
    rc = args.func(args)
    assert rc == 0

    manifest = out_base / "runs" / run_id / "manifest.json"
    assert manifest.is_file()
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["run_id"] == run_id
    assert data["customer_id"] == "rehearsal-client"
    assert data.get("dry_run") is True
    assert data.get("rehearsal") is True

    placeholder = out_base / "raw" / "_rehearsal_rehearsal-client.jsonl"
    assert placeholder.is_file()

    evidence = out_base / "runs" / run_id / "evidence.zip"
    deliverable = out_base / "runs" / run_id / "deliverable.zip"
    assert evidence.is_file()
    assert deliverable.is_file()