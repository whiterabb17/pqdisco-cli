import json
from pathlib import Path

from pqdisco.export_cbom import export_cbom
from pqdisco.export_report import render_markdown
from pqdisco.merge import merge_dir, write_jsonl
from pqdisco.schema import make_finding


def test_merge_and_cbom(tmp_path: Path):
    raw = tmp_path / "raw"
    raw.mkdir()
    f = make_finding(
        host="h1",
        surface="tls",
        algorithms=["TLSv1.2", "P-256"],
        collector="test",
        key="h1:443",
    )
    write_jsonl(raw / "a.jsonl", [f])
    merged = merge_dir(raw)
    assert len(merged) == 1
    out = tmp_path / "cbom.json"
    export_cbom(merged, out)
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["bomFormat"] == "CycloneDX"
    assert len(doc["components"]) == 1
    md = render_markdown(merged, profile_name="unit")
    assert "PQC" in md or "CNSA" in md
