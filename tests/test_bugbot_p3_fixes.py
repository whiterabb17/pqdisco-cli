"""Regressions for the post-Phase-3 Bugbot review."""

from __future__ import annotations

import multiprocessing
import struct
import time
from pathlib import Path

import pytest

from pqdisco import artifacts
from pqdisco.fsutil import path_lock
from pqdisco.paths import rules_dir
from pqdisco.schema import make_finding
from pqdisco.score import load_rules, score_findings


@pytest.fixture(scope="module")
def rules():
    return load_rules(rules_dir())


def test_ec_cert_signed_by_rsa_ca_is_not_weak_rsa(rules) -> None:
    for ev in (
        {"key_algorithm": "EC", "key_size": 384, "curve": "secp384r1"},
        {"key_size": 384},  # evidence without key_algorithm: the curve token alone must suffice
    ):
        f = make_finding(host="web", surface="x509_chain", algorithms=["P-384", "sha384WithRSAEncryption"],
                         evidence={"cert_role": "leaf", **ev}, collector="c")
        s = score_findings([f], rules)[0][0]
        assert s["posture"] != "remove" or "rsa_below_3072" not in " ".join(s["matched_rules"]), s
    root = make_finding(host="h", surface="cert", algorithms=["P-384", "sha256WithRSAEncryption"],
                        evidence={"cert_role": "root", "key_algorithm": "EC", "key_size": 384}, collector="c")
    s = score_findings([root], rules)[0][0]
    assert s["root_context"]["rule"] == "root_ecc_p384" and s["posture"] == "interim_cnsa1"
    rsa = make_finding(host="h", surface="cert", algorithms=["RSA-2048", "sha256WithRSAEncryption"],
                       evidence={"key_algorithm": "RSA", "key_size": 2048}, collector="c")
    assert score_findings([rsa], rules)[0][0]["posture"] == "remove"


@pytest.mark.parametrize(
    "blob",
    [b"\xc6", b"\xc6\xd0", b"\xc6\xff\x00\x00", b"\x99\x00\x10\x04\x00", b"\xc6\x05\x04\x00\x00\x00\x00"],
)
def test_malformed_pgp_never_raises(blob) -> None:
    assert isinstance(artifacts.pgp_key_info(blob), list)


def test_malformed_keyring_does_not_abort_scan(tmp_path) -> None:
    (tmp_path / "bad.gpg").write_bytes(b"\x99\xff\xff" + b"\x04" * 3)
    (tmp_path / "bad.asc").write_bytes(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxsBN\n-----END PGP PUBLIC KEY BLOCK-----")
    assert artifacts.scan_paths("h", [str(tmp_path)], authenticode=lambda f: []) == []


def _hold_lock(path: str, ready, release) -> None:
    import sys
    from pqdisco.fsutil import path_lock as pl

    with pl(Path(path)):
        ready.set()
        release.wait(10)


def test_path_lock_is_cross_process_and_reentrant(tmp_path) -> None:
    target = tmp_path / "acme.yaml"
    with path_lock(target):
        with path_lock(target):  # re-entrant in the same thread
            pass
    ctx = multiprocessing.get_context("spawn")
    ready, release = ctx.Event(), ctx.Event()
    p = ctx.Process(target=_hold_lock, args=(str(target), ready, release))
    p.start()
    try:
        assert ready.wait(30)
        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            with path_lock(target, timeout=0.3):
                pass
        assert time.monotonic() - t0 >= 0.25
    finally:
        release.set()
        p.join(15)
    with path_lock(target, timeout=5):
        pass


def test_atomic_write_survives_open_reader(tmp_path) -> None:
    import threading

    from pqdisco.fsutil import atomic_write_text

    target = tmp_path / "doc.yaml"
    target.write_text("a: 1\n", encoding="utf-8")
    fh = open(target, encoding="utf-8")  # noqa: SIM115 — simulates an unlocked reader mid-read
    timer = threading.Timer(0.3, fh.close)
    timer.start()
    try:
        atomic_write_text(target, "a: 2\n")
    finally:
        timer.cancel()
        fh.close()
    assert target.read_text(encoding="utf-8") == "a: 2\n"
