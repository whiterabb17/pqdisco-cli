"""Phase 7: Entra QSP roadmap gaps, OpenSSL 3.5 hybrid offer, WireGuard rotation fields.

No live Azure and no live TLS. Handshake text is a fixture.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

from pqdisco.paths import collectors_dir, rules_dir
from pqdisco.score import load_rules, score_findings

for sub in ("network", "cloud/azure", "unix", "vendor"):
    path = str(collectors_dir() / sub)
    if path not in sys.path:
        sys.path.insert(0, path)

import collect_azure_posture as az  # noqa: E402
import collect_host_crypto as unix  # noqa: E402
import fingerprint_vendors as fv  # noqa: E402
from tls_ssh_probe import (  # noqa: E402
    HYBRID_MLKEM_GROUP,
    offer_hybrid_mlkem_group,
    openssl_offers_hybrid_group,
    parse_openssl_version,
    parse_s_client_negotiated_group,
)

WG = """[Interface]
PrivateKey = super-secret-interface-key
[Peer]
PublicKey = peer-public-one
PresharedKey = super-secret-psk
AllowedIPs = 10.0.0.0/24
Endpoint = vpn.example.com:51820
"""

SCLIENT_HYBRID = """
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Negotiated TLS1.3 group: X25519MLKEM768
"""

SCLIENT_CLASSICAL = """
Protocol version: TLSv1.3
Negotiated TLS1.3 group: X25519
Peer Temp Key: X25519, 253 bits
"""


def test_openssl_version_gate():
    assert parse_openssl_version("OpenSSL 3.5.0 8 Apr 2025") == (3, 5, 0)
    assert parse_openssl_version("OpenSSL 3.4.1 11 Feb 2025") == (3, 4, 1)
    assert openssl_offers_hybrid_group((3, 5)) is True
    assert openssl_offers_hybrid_group((3, 4, 1)) is False
    assert openssl_offers_hybrid_group(None) is False


def test_s_client_prefers_hybrid_group():
    assert parse_s_client_negotiated_group(SCLIENT_HYBRID) == "X25519MLKEM768"
    assert parse_s_client_negotiated_group(SCLIENT_CLASSICAL) == "X25519"


def test_offer_hybrid_group_uses_openssl_35_and_does_not_connect_when_older():
    calls: list[list[str]] = []

    def runner(argv: list[str], timeout: float) -> str:
        calls.append(argv)
        assert timeout > 0
        if "s_client" not in argv:
            return "OpenSSL 3.4.2 1 Mar 2025\n"
        raise AssertionError("s_client must not run when OpenSSL is older than 3.5")

    older = offer_hybrid_mlkem_group("login.microsoftonline.com", runner=runner)
    assert older["offered"] is False and older["reason"] == "openssl_below_3_5"
    assert calls == [["openssl", "version"]]

    def newer(argv: list[str], timeout: float) -> str:
        calls.append(argv)
        if "s_client" not in argv:
            return "OpenSSL 3.5.0 8 Apr 2025\n"
        assert HYBRID_MLKEM_GROUP in argv
        assert "login.microsoftonline.com:443" in argv
        return SCLIENT_CLASSICAL

    calls.clear()
    offered = offer_hybrid_mlkem_group("login.microsoftonline.com", runner=newer)
    assert offered["offered"] is True and offered["selected"] is False
    assert offered["negotiated_group"] == "X25519"
    assert any(HYBRID_MLKEM_GROUP in argv for argv in calls)


def test_offer_hybrid_selected_from_fixture_text():
    selected = offer_hybrid_mlkem_group(
        "login.microsoftonline.com",
        version_text="OpenSSL 3.5.1 1 May 2025",
        s_client_text=SCLIENT_HYBRID,
    )
    assert selected["offered"] is True and selected["selected"] is True
    assert selected["negotiated_group"] == HYBRID_MLKEM_GROUP


def test_qsp_gaps_come_from_vendor_roadmap_and_do_not_score_as_pq():
    findings: list[dict] = []
    az.entra_qsp_roadmap_gaps(findings, tenant_id="common")
    by_id = {f["evidence"]["roadmap_gap"]: f for f in findings}
    assert set(by_id) == {"entra_login_mlkem", "key_vault_pq_key_types"}
    assert "not generally observed" in by_id["entra_login_mlkem"]["evidence"]["gap"].lower()
    assert "managed hsm" in by_id["key_vault_pq_key_types"]["evidence"]["gap"].lower()
    assert by_id["entra_login_mlkem"]["host"] == "qsp:entra-login"
    scored, errors = score_findings(findings, load_rules(rules_dir()))
    assert errors == 0
    assert all(f["posture"] != "pq_hybrid" for f in scored)


def test_observed_login_and_key_type_close_the_gap_flags():
    findings = [
        {
            "collector": "azure.key_vault.key",
            "algorithms": ["KeyVault", "ML-KEM"],
            "evidence": {"key": {"kty": "ML-KEM"}},
        }
    ]
    az.entra_qsp_roadmap_gaps(
        findings,
        hybrid={"selected": True, "offered": True, "negotiated_group": HYBRID_MLKEM_GROUP, "reason": "negotiated"},
    )
    gaps = [f for f in findings if f.get("collector") == "azure.entra.qsp"]
    assert len(gaps) == 2
    assert all(f["evidence"]["observed"] is True for f in gaps)
    assert all("roadmap_gap" not in f["evidence"] for f in gaps)


def test_entra_probe_records_offered_group_from_fixture():
    findings: list[dict] = []
    hybrid = az.probe_entra_login_mlkem(
        findings,
        version_text="OpenSSL 3.5.0 8 Apr 2025",
        s_client_text=SCLIENT_HYBRID,
    )
    assert hybrid["selected"] is True
    finding = findings[0]
    assert finding["collector"] == "azure.entra.mlkem_probe"
    assert HYBRID_MLKEM_GROUP in finding["algorithms"]
    assert finding["evidence"]["offered"] is True
    assert "roadmap_gap" not in finding["evidence"]
    dumped = json.dumps(finding)
    assert "BEGIN CERTIFICATE" not in dumped


def test_wireguard_rotation_fields_on_unix_and_fingerprint(tmp_path: Path):
    conf = tmp_path / "wg0.conf"
    conf.write_text(WG, encoding="utf-8")
    old = time.time() - 120 * 86400
    os.utime(conf, (old, old))

    from pqdisco import artifacts

    algs, ev = artifacts.wireguard_config_fields(conf)
    dumped = json.dumps({"algs": algs, "ev": ev})
    assert "super-secret" not in dumped
    assert ev["config_age_days"] >= 119
    assert ev["peers"][0]["config_age_days"] == ev["config_age_days"]
    assert ev["peers"][0]["psk_rotation_due"] is True
    assert ev["peers"][0]["config_mtime"].endswith("Z")

    host_findings: list[dict] = []
    unix._vpn_stacks("edge", host_findings, wireguard_dir=tmp_path)
    host = next(f for f in host_findings if f["evidence"].get("peers"))
    assert host["evidence"]["peers"][0]["config_age_days"] >= 119
    assert "super-secret" not in json.dumps(host)

    vendor = fv.collect(
        {"profile_name": "lab", "vendors": [], "wireguard_configs": [str(conf)]},
        rules_dir(),
    )
    wg = next(f for f in vendor if f["collector"] == "vendor.wireguard")
    assert wg["evidence"]["peers"][0]["config_mtime"] == ev["config_mtime"]
    assert "super-secret" not in json.dumps(wg)
