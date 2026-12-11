"""Host collector JSONL contract (self-test golden shape)."""

from __future__ import annotations

import json
from pathlib import Path

from pqdisco.run_manifest import validate_finding_contract
from pqdisco.run_collectors import write_self_test_findings
from pqdisco.schema import CONTRACT_FIELDS, loads_jsonl


def test_self_test_findings_have_contract_fields(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    paths = write_self_test_findings(raw, customer_id="demo")
    jsonl_paths = [p for p in paths if p.suffix == ".jsonl"]
    assert len(jsonl_paths) >= 2

    all_findings: list[dict] = []
    for p in jsonl_paths:
        text = p.read_text(encoding="utf-8")
        for line in text.splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            all_findings.append(obj)

    assert len(all_findings) >= 8
    for f in all_findings:
        for field in CONTRACT_FIELDS:
            assert field in f, f"missing {field} in {f.get('asset_id')}"
        assert validate_finding_contract(f) == []
        assert f["host_id"]
        assert f["collected_at"]
        assert isinstance(f["confidence"], (int, float))
        assert f["algorithm_or_protocol"] == ", ".join(str(a) for a in f["algorithms"])


def test_self_test_unix_and_windows_files(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    write_self_test_findings(raw, customer_id=None)
    win = raw / "windows_host.jsonl"
    unix = raw / "unix_host.jsonl"
    assert win.exists()
    assert unix.exists()
    win_findings = loads_jsonl(win.read_text(encoding="utf-8"))
    unix_findings = loads_jsonl(unix.read_text(encoding="utf-8"))
    assert any(f["collector"].startswith("windows.") for f in win_findings)
    assert any(f["collector"] == "unix.collect_host_crypto" for f in unix_findings)