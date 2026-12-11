"""Phase 10 hardening checks: path traversal, redaction, yaml safety."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from pqdisco.merge import _redact_secrets, normalize_finding
from pqdisco.schema import make_finding


def test_redact_api_secrets():
    ev = _redact_secrets(
        {
            "api_key": "super-secret",
            "authorization": "Bearer abc.def",
            "note": "ok",
            "headers": {"Authorization": "Bearer xyz"},
        }
    )
    assert "super-secret" not in json.dumps(ev)
    assert "Bearer abc.def" not in json.dumps(ev)
    assert ev.get("note") == "ok"


def test_normalize_preserves_safe_fields():
    f = normalize_finding(
        make_finding(
            host="h",
            surface="tls",
            algorithms=["TLSv1.3"],
            evidence={"api_token": "leak-me"},
            collector="t",
        )
    )
    assert "leak-me" not in json.dumps(f.get("evidence") or {})


def test_profile_yaml_safe_load_rejects_python_objects():
    # safe_load must not instantiate arbitrary Python objects
    dangerous = "!!python/object/apply:os.system ['echo pwned']\n"
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(dangerous)


def test_agent_pack_path_confinement(tmp_path: Path):
    from pqdisco.agent_ops import build_agent_evidence_zip, ingest_agent_pack

    raw = tmp_path / "stage"
    raw.mkdir()
    f = raw / "unix_host_acme.jsonl"
    f.write_text(
        json.dumps(make_finding(host="x", surface="ssh", algorithms=["ssh-ed25519"], collector="t"))
        + "\n",
        encoding="utf-8",
    )
    pack = tmp_path / "pack.zip"
    build_agent_evidence_zip(
        pack,
        customer_id="acme",
        run_id="run-sec",
        raw_files=[f],
        host_id="host1",
    )
    out_base = tmp_path / "out"
    out_base.mkdir()
    result = ingest_agent_pack(pack, out_base, require_checksum=True)
    assert result
    # Extracted files must stay under out_base
    for p in (out_base / "raw").rglob("*"):
        if p.is_file():
            assert out_base.resolve() in p.resolve().parents or p.resolve().parent == out_base.resolve()
