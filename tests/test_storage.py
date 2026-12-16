"""Default PlainStore and storage helpers."""

from __future__ import annotations

from pathlib import Path

from pqdisco import storage as store


def test_plain_round_trip(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PQDISCO_HOME", str(tmp_path))
    store.reset()
    path = tmp_path / "out" / "x.json"
    store.write_text(path, '{"a":1}')
    assert path.read_text(encoding="utf-8") == '{"a":1}'
    assert store.read_text(path) == '{"a":1}'
    store.reset()


def test_staging_ingest(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PQDISCO_HOME", str(tmp_path))
    store.reset()
    staging = store.staging_dir(purpose="test")
    src = staging / "blob.txt"
    src.write_text("hello", encoding="utf-8")
    dest = tmp_path / "out" / "blob.txt"
    store.ingest_and_shred(src, dest)
    assert dest.read_text(encoding="utf-8") == "hello"
    assert not src.exists()
    store.reset()
