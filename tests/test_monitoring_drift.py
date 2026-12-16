"""Phase 5: drift engine + API, monitoring scheduler, IKE/IPsec parsing + probes, WireGuard PSK, isolation."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import asyncio
import json
import os
import sys
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from pqdisco import artifacts
from pqdisco.isolation import export_isolation, isolation_reason, isolation_rows
from pqdisco.schema import finding_rule_key, make_finding
from pqdisco.score import classify_algorithms, load_rules

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(collectors_dir() / "network"))
sys.path.insert(0, str(collectors_dir() / "unix"))
sys.path.insert(0, str(collectors_dir() / "cloud" / "azure"))

TOKEN = "test-token-monitor"


def _posture(algs: list[str]) -> str:
    return classify_algorithms(algs, {}, load_rules(rules_dir())["cnsa"])[0]


def _f(host: str, rule: str, posture: str, surface: str = "tls", key: str = "443") -> dict:
    f = make_finding(host=host, surface=surface, algorithms=[rule], collector="probe", key=key)
    f.update(posture=posture, matched_rules=[rule], primary_rule_id=rule)
    return f


def _write_snap(hist: Path, run_id: str, findings: list[dict], mtime: float) -> None:
    hist.mkdir(parents=True, exist_ok=True)
    p = hist / f"{run_id}_findings.json"
    p.write_text(json.dumps(findings), encoding="utf-8")
    os.utime(p, (mtime, mtime))


def _h() -> dict[str, str]:
    return {"X-PQDisco-Token": TOKEN}


def _profile(root: Path, cid: str, *, mode: str = "all", authorized: bool = True, enabled: bool = True) -> None:
    data = {
        "customer": {"id": cid, "name": cid},
        "monitoring": {"enabled": enabled, "interval_hours": 24, "mode": mode},
        "authorization": {"confirmed": authorized, "ticket": "CHG-1" if authorized else ""},
    }
    (root / "profiles" / f"{cid}.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")


# --- IKE / IPsec ---------------------------------------------------------------------------------

SWANCTL = """
connections {
    site-a {
        version = 2
        proposals = aes256-sha256-modp2048, aes256gcm16-prfsha384-ecp384-ke1_mlkem768
        ppk_id = branch-ppk
        ppk_required = yes
        children {
            net {
                esp_proposals = aes128-sha1-modp1024
            }
        }
    }
}
secrets { ike-1 { secret = "do-not-read" } }
"""

LIBRESWAN = """
config setup
    protostack=netkey
conn legacy
    ikev2=no
    ike=3des-md5;modp1024
    phase2alg=aes-sha1
"""


def test_ike_proposal_tokens() -> None:
    assert artifacts.ike_proposal_tokens("aes256gcm16-prfsha384-ecp384-ke1_mlkem768") == [
        "P-384", "ML-KEM-768", "AES-256", "SHA-384"]
    assert set(artifacts.ike_proposal_tokens("3des-md5-modp1024")) == {"dh1024", "3DES", "HMAC-MD5"}
    assert "X25519" in artifacts.ike_proposal_tokens("aes256-sha256-curve25519")
    assert "P-384" in artifacts.ike_proposal_tokens("aes256-sha2;dh20")


def test_parse_ike_config_strongswan_ppk_and_no_secrets() -> None:
    p = artifacts.parse_ike_config(SWANCTL)
    assert p["ppk"] is True
    assert "site-a" in p["conns"]
    assert {"modp2048", "ML-KEM-768", "dh1024", "HMAC-SHA1-96"} <= set(p["tokens"])
    assert "do-not-read" not in json.dumps(p)


def test_parse_ike_config_libreswan() -> None:
    p = artifacts.parse_ike_config(LIBRESWAN)
    assert "legacy" in p["conns"]
    assert {"3DES", "HMAC-MD5", "dh1024"} <= set(p["tokens"])
    assert p["ppk"] is False


def test_parse_swanctl_sas() -> None:
    out = """
site-a: #1, ESTABLISHED, IKEv2
  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384/ML_KEM_768
  net: #2, INSTALLED, TUNNEL, ESP:AES_CBC-128/HMAC_SHA1_96
"""
    toks = artifacts.parse_swanctl_sas(out)
    assert {"AES-256", "SHA-384", "P-384", "ML-KEM-768", "AES-128", "HMAC-SHA1-96"} <= set(toks)


def test_ms_ipsec_tokens() -> None:
    assert artifacts.ms_ipsec_tokens(["GCMAES256", "SHA384", "ECP384", "PFS24", "DES3", "MD596"]) == [
        "AES-256", "SHA-384", "P-384", "IKE group 24", "3DES", "HMAC-MD5"]


def test_ike_rules_classify() -> None:
    assert _posture(["IKE", "3DES"]) == "remove"
    assert _posture(["IKE", "IKEv1"]) == "remove"
    assert _posture(["IKE", "modp1536"]) == "remove"
    assert _posture(["IKE", "AES-256", "modp4096", "SHA-384"]) == "interim_cnsa1"


def test_unix_ike_config_findings(tmp_path: Path) -> None:
    import collect_host_crypto as chc

    (tmp_path / "swanctl.conf").write_text(SWANCTL, encoding="utf-8")
    (tmp_path / "ipsec.secrets").write_text(': PSK "topsecret"\nproposals = aes', encoding="utf-8")
    globs = (str(tmp_path / "swanctl.conf"), str(tmp_path / "*.secrets"))
    out = chc.ike_config_findings("h1", globs, runner=lambda cmd: "")
    assert len(out) == 1
    f = out[0]
    assert f["surface"] == "ike" and "RFC8784_PPK" in f["algorithms"]
    assert "topsecret" not in json.dumps(f)


def test_azure_vpn_connection_never_exports_shared_key() -> None:
    import collect_azure_posture as az

    conns = [
        {"id": "/subscriptions/s/resourceGroups/rg1/providers/x/c1", "name": "c1", "sharedKey": "SECRET",
         "connectionProtocol": "IKEv2",
         "ipsecPolicies": [{"ikeEncryption": "GCMAES256", "ikeIntegrity": "SHA384", "dhGroup": "ECP384",
                            "ipsecEncryption": "GCMAES256", "ipsecIntegrity": "GCMAES256", "pfsGroup": "ECP384",
                            "saLifeTimeSeconds": 3600}]},
        "malformed",
        {"id": "/subscriptions/s/resourceGroups/rg1/providers/x/c2", "name": "c2", "connectionProtocol": "IKEv1"},
    ]
    findings: list = []
    az.collect_vpn_connections(["rg1"], findings, az=lambda args: conns)
    assert len(findings) == 2
    assert "SECRET" not in json.dumps(findings)
    custom, default = findings
    assert {"AES-256", "SHA-384", "P-384"} <= set(custom["algorithms"])
    assert "azure_default_ipsec_policy" in default["algorithms"] and "IKEv1" in default["algorithms"]
    assert custom["surface"] == "ike"


IKE_SCAN_V1 = """Starting ike-scan 1.9.5 with 1 hosts
10.0.0.1  Main Mode Handshake returned HDR=(CKY-R=abc) SA=(Enc=3DES Hash=SHA1 Group=2:modp1024 Auth=PSK LifeType=Seconds LifeDuration=28800)
"""
IKE_SCAN_V2 = """10.0.0.1  IKEv2 SA_INIT Handshake returned HDR=(CKY-R=def, IKEv2) SA=(Encr=AES_CBC,KeyLength=256 Integ=HMAC_SHA2_256_128 Prf=HMAC_SHA2_256 DH_Group=19:ecp256)
"""


def test_parse_ike_scan() -> None:
    import tls_ssh_probe as tsp

    p = tsp.parse_ike_scan(IKE_SCAN_V1 + IKE_SCAN_V2)
    assert p["ikev1"] and p["ikev2"]
    assert {"3DES", "HMAC-SHA1-96", "dh1024", "IKEv1", "AES-256", "SHA-256", "P-256"} <= set(p["tokens"])


def test_ike_probe_requires_opt_in_and_binary() -> None:
    import tls_ssh_probe as tsp

    calls: list = []

    def runner(cmd):
        calls.append(cmd)
        return IKE_SCAN_V1

    base = {"ike_targets": [{"host": "10.0.0.1", "device": "fw1"}]}
    which = lambda name: "/usr/bin/ike-scan"  # noqa: E731
    assert tsp.run_ike_probes(base, runner=runner, which=which) == []
    authed = {**base, "authorization": {"checklist": {"ike_active_probe": True}}}
    assert tsp.run_ike_probes(authed, runner=runner, which=lambda n: None) == []
    assert calls == []
    out = tsp.run_ike_probes(authed, runner=runner, which=which)
    assert len(out) == 1 and out[0]["surface"] == "ike" and "3DES" in out[0]["algorithms"]
    assert out[0]["device"] == "fw1"


def test_profile_derives_ike_targets_only_when_opted_in() -> None:
    from pqdisco.profile import expand_profile

    p = expand_profile({
        "customer": {"id": "c"},
        "ike_targets": [{"host": "203.0.113.9"}],
        "devices": [
            {"name": "fw1", "ip": "10.0.0.1", "role": "firewall", "probes": {"ike": True}},
            {"name": "fw2", "ip": "10.0.0.2", "role": "firewall"},
        ],
    })
    assert [t["host"] for t in p["ike_targets"]] == ["10.0.0.1"]


# --- WireGuard -----------------------------------------------------------------------------------

WG_PARTIAL = """[Interface]
PrivateKey = aaaa
[Peer]
PublicKey = peer1
PresharedKey = bbbb
AllowedIPs = 10.0.0.0/24
[Peer]
PublicKey = peer2
AllowedIPs = 10.1.0.0/24, 10.2.0.0/24
Endpoint = vpn.example.com:51820
"""


def test_wireguard_per_peer_psk(tmp_path: Path) -> None:
    conf = tmp_path / "wg0.conf"
    conf.write_text(WG_PARTIAL, encoding="utf-8")
    algs, ev = artifacts.wireguard_config_fields(conf)
    assert "PresharedKey_missing" in algs
    assert ev["peers_with_psk"] == 1 and ev["peers_without_psk"] == 1 and ev["psk_status"] == "partial"
    dumped = json.dumps(ev)
    assert "aaaa" not in dumped and "bbbb" not in dumped and "peer1" not in dumped
    assert ev["peers"][1]["endpoint"] == "vpn.example.com" and ev["peers"][1]["allowed_ips"] == 2
    assert isinstance(ev["config_age_days"], int) and ev["config_mtime"].endswith("Z")
    assert ev["peers"][0]["config_mtime"] == ev["config_mtime"]
    assert ev["peers"][0]["psk_rotation_due"] is False  # fresh config, even with a PSK
    assert ev["peers"][1]["psk_rotation_due"] is False  # no PSK, so not a rotation of an existing one

    conf.write_text(WG_PARTIAL.replace("AllowedIPs = 10.1.0.0/24", "PresharedKey = cccc\nAllowedIPs = 10.1.0.0/24"),
                    encoding="utf-8")
    algs, ev = artifacts.wireguard_config_fields(conf)
    assert algs == ["WireGuard", "PresharedKey_present"] and ev["kex"] == "X25519+PSK"
    assert _posture(algs) == "interim_cnsa1"

    dpapi = tmp_path / "wg1.conf.dpapi"
    dpapi.write_bytes(b"\x01\x00\x00binary")
    algs, ev = artifacts.wireguard_config_fields(dpapi)
    assert "PresharedKey_unknown" in algs and ev["psk_status"] == "unknown"
    assert isinstance(ev["config_age_days"], int) and "peers" not in ev


# --- isolation -----------------------------------------------------------------------------------


def test_isolation_reasons() -> None:
    today = date(2026, 12, 10)
    wg = _f("gw", "ecc_non_cnsa", "remove", surface="config", key="wg0")
    wg["algorithms"] = ["WireGuard", "X25519", "PresharedKey_missing"]
    assert isolation_reason(wg, today) == "wireguard_no_psk"
    sophos = _f("fw", "x", "remove", surface="vendor")
    sophos["unsupported_equipment"] = {"matched_ids": ["sophos_xg_sg"], "eos": "2025-03-31"}
    assert isolation_reason(sophos, today) == "sophos_legacy"
    eos = _f("sw", "x", "remove", surface="ssh")
    eos["unsupported_equipment"] = {"id": "old_switch", "eos": "2024-01-01"}
    assert isolation_reason(eos, today) == "past_eos"
    unifi = _f("ap", "x", "interim_cnsa1", surface="tls")
    unifi["vendor_name"] = "unifi"
    assert isolation_reason(unifi, today) == "unifi_no_pqc"
    host = _f("srv", "x", "remove", surface="host")
    host["unsupported_equipment"] = {"id": "win2012", "eos": "2023-10-10"}
    assert isolation_reason(host, today) is None  # not a network path
    assert isolation_reason(_f("ok", "x", "cnsa2_ready"), today) is None


def test_isolation_export_groups_by_segment(tmp_path: Path) -> None:
    wg = _f("10.0.0.5", "ecc_non_cnsa", "remove", surface="config", key="wg0")
    wg["algorithms"] = ["WireGuard", "PresharedKey_missing"]
    unifi = _f("10.0.0.9", "x", "interim_cnsa1", surface="tls")
    unifi["vendor_name"] = "unifi"
    profile = {"devices": [{"name": "edge", "ip": "10.0.0.5", "segment": "dmz"},
                           {"name": "ap", "ip": "10.0.0.9"}]}
    rows = isolation_rows([wg, unifi], profile)
    assert [(r["device"], r["segment"]) for r in rows] == [("edge", "dmz"), ("ap", "")]
    paths = export_isolation([wg, unifi], profile, tmp_path)
    text = paths[0].read_text(encoding="utf-8")
    assert "### Segment: dmz" in text and "(no segment recorded)" in text
    assert "Advisory only" in text and "PresharedKey" in text
    # A clean follow-up run removes the stale guidance instead of serving it as current
    assert export_isolation([_f("ok", "x", "cnsa2_ready")], profile, tmp_path) == []
    assert not paths[0].exists()
