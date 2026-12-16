from __future__ import annotations

from pathlib import Path

import pytest

from pqdisco.agent_ops import (
    AgentIngestError,
    build_agent_evidence_zip,
    generate_ecdsa_p384_keypair,
    ingest_agent_pack,
    sign_sha256sums_ecdsa_p384,
    verify_ecdsa_p384_signature,
)
from pqdisco import storage as store


def test_ecdsa_round_trip(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PQDISCO_HOME", str(tmp_path))
    store.reset()
    priv, pub = generate_ecdsa_p384_keypair()
    body = b"abc  manifest.json\n"
    sig = sign_sha256sums_ecdsa_p384(body, priv)
    verify_ecdsa_p384_signature(body, sig, pub)
    with pytest.raises(AgentIngestError):
        verify_ecdsa_p384_signature(b"tampered", sig, pub)


def test_ingest_rejects_tampered_ecdsa(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PQDISCO_HOME", str(tmp_path))
    store.reset()
    priv, pub = generate_ecdsa_p384_keypair()
    (tmp_path / "out").mkdir()
    store.write_bytes(tmp_path / "out" / "agent-keys" / "b1.pub.pem", pub)
    raw = tmp_path / "sample.jsonl"
    raw.write_text('{"host":"h1","algorithms":["RSA-2048"]}\n', encoding="utf-8")
    monkeypatch.setenv("AGENT_ECDSA_PRIVATE_KEY_PEM", priv.decode("utf-8"))
    pack = tmp_path / "pack.zip"
    build_agent_evidence_zip(
        pack,
        customer_id="acme",
        run_id="r1",
        host_id="h1",
        raw_files=[raw],
    )
    # Tamper raw member without updating signature
    import zipfile

    with zipfile.ZipFile(pack, "a") as zf:
        zf.writestr("raw/sample.jsonl", b'{"host":"h1","algorithms":["TAMPER"]}\n')
    with pytest.raises(AgentIngestError):
        ingest_agent_pack(pack, tmp_path / "out", require_checksum=True, require_signature=True)
