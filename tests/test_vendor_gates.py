"""Phase 4: version-gate comparator, platform capability gates, EOS, LATICE / gate POA&M items,
upgrade-path table and opt-in authenticated appliance probes."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import json
import sys
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(collectors_dir() / "vendor"))
from pqdisco.schema import make_finding  # noqa: E402
from pqdisco.score import load_rules, score_findings  # noqa: E402
from pqdisco.versions import compare_versions, evaluate_gates, parse_version, primary_gate  # noqa: E402

import fingerprint_vendors as fv  # noqa: E402

RULES = load_rules(rules_dir())


# --- comparator ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("9.18", (9, 18)),
        ("9.18(3)24", (9, 18, 3, 24)),
        ("22.0 MR2", (22, 0, 2)),
        ("21.5.0 GA-Build169", (21, 5, 0)),
        ("7.6.1 build3410", (7, 6, 1)),
        ("v7.4.3", (7, 4, 3)),
        ("17.9.4a", (17, 9, 4)),
        ("OpenSSL 3.0.13 30 Jan 2024", (3, 0, 13)),
        ("", None),
        ("unknown", None),
    ],
)
def test_parse_version(raw, expected):
    assert parse_version(raw) == expected


def test_compare_versions_padding_and_order():
    assert compare_versions("9.18", "9.18.0") == 0
    assert compare_versions("9.18(3)", "9.18") == 1
    assert compare_versions("9.9", "9.18") == -1
    assert compare_versions("22.0 MR1", "22.0 MR2") == -1
    assert compare_versions("22.0 MR3", "22.0 MR2") == 1
    with pytest.raises(ValueError):
        compare_versions("x", "1.0")


def test_evaluate_gates_products_below_and_unknown():
    gates = RULES["vendor"]["cisco"]["version_gates"]
    asa = evaluate_gates(gates, "asa", "9.18(4)")
    names = {g["gate"]: g["met"] for g in asa}
    assert names == {"asa_ppk_min": True, "asa_hybrid_min": False, "asa_mlkem_target": False}
    pg = primary_gate(asa)
    assert pg["gate"] == "asa_hybrid_min" and pg["kind"] == "capability"
    # ASA gates stop at the 10.x train; FTD gate only applies to FTD.
    assert evaluate_gates(gates, "asa", "10.1") == []
    ftd = evaluate_gates(gates, "ftd", "10.2")
    assert [g["gate"] for g in ftd] == ["ftd_mlkem_target"] and ftd[0]["met"] is False
    unknown = evaluate_gates(gates, "asa", "")
    assert unknown and all(g["met"] is None for g in unknown)


def test_legacy_string_gate_still_supported():
    res = evaluate_gates({"old": "7.6"}, "fortigate", "7.4.3")
    assert res[0]["met"] is False and res[0]["required"] == "7.6"


# --- scoring ------------------------------------------------------------------------------


def _vendor_finding(name: str, product: str, version: str) -> dict:
    # example.* hosts are never live-probed
    return fv.assess_vendor(
        {"name": name, "host": f"example.{name}-{product}", "product": product,
         "version": version, "device": f"{name}-{product}"},
        RULES["vendor"],
        RULES["unsupported"].get("rot_hardware"),
    )


def test_vendor_gate_scoring_capability_vs_target():
    scored, _ = score_findings(
        [_vendor_finding("cisco", "asa", "9.18(4)"), _vendor_finding("cisco", "ftd", "10.2")], RULES
    )
    asa, ftd = scored
    assert asa["version_gate"]["gate"] == "asa_hybrid_min"
    assert asa["version_gate"]["required"] == "9.19"
    assert not any(str(r).startswith("gate:") for r in asa["matched_rules"])
    assert ftd["version_gate"]["kind"] == "target"
    assert any("Gate asa_ppk_min" in n for n in _vendor_finding("cisco", "asa", "9.18")["evidence"]["notes"])


def test_sfos_mr_gate():
    scored, _ = score_findings(
        [_vendor_finding("sophos", "xgs", "22.0 MR1"), _vendor_finding("sophos", "xgs", "22.0 MR2")], RULES
    )
    assert scored[0]["version_gate"]["met"] is False
    assert scored[1]["version_gate"]["met"] is True
    assert not any(r.startswith("gate:") for r in scored[1]["matched_rules"])


@pytest.mark.parametrize(
    "banner, current, met",
    [
        ("SSH-2.0-OpenSSH_for_Windows_8.1", "8.1", False),
        ("SSH-2.0-OpenSSH_for_Windows_10.0", "10.0", True),
        ("SSH-2.0-OpenSSH_10.2p1 Debian", "10.2p", True),
    ],
)
def test_openssh_banner_versions(banner, current, met):
    f = make_finding(host="h", surface="ssh", algorithms=["ssh_banner"], evidence={"banner": banner},
                     collector="net.probe", key="22")
    scored, _ = score_findings([f], RULES)
    assert scored[0]["version_gate"]["current"] == current
    assert scored[0]["version_gate"]["met"] is met


def test_unparseable_banner_yields_no_gate():
    f = make_finding(host="h", surface="ssh", algorithms=["ssh_banner"], evidence={"banner": "SSH-2.0-OpenSSH"},
                     collector="net.probe", key="22")
    scored, _ = score_findings([f], RULES)
    assert "version_gate" not in scored[0]


def test_gate_does_not_change_finding_rule_key():
    from pqdisco.schema import finding_rule_key

    f = make_finding(host="lnx", surface="ssh", algorithms=["ssh_banner", "ssh-dss"],
                     evidence={"banner": "SSH-2.0-OpenSSH_9.6p1"}, collector="net.probe", key="22")
    with_gate, _ = score_findings([f], RULES)
    no_platform = {**RULES, "platform": {}}
    without_gate, _ = score_findings([f], no_platform)
    assert with_gate[0]["version_gate"]["met"] is False
    assert finding_rule_key(with_gate[0]) == finding_rule_key(without_gate[0])


def test_eos_copied_from_unsupported():
    f = make_finding(host="old", surface="host", algorithms=["windows_os", "windows_server_2012"],
                     evidence={"build": "9600"}, collector="windows.enterprise", key="os")
    scored, _ = score_findings([f], RULES)
    assert scored[0]["unsupported_equipment"]["eos"] == "2023-10-10"


# --- POA&M --------------------------------------------------------------------------------


def _profile(**vendors_status) -> dict:
    return {
        "customer": {"id": "acme"},
        "devices": [{"name": "cisco-fw", "ip": "unknown", "vendor": "cisco", "product": "asa"}],
        "vendors": [{"name": k, "latice_status": v} for k, v in vendors_status.items()],
    }


def test_explicit_vendor_rows_keep_probe_settings():
    from pqdisco.profile import expand_profile

    prof = expand_profile(
        {
            "customer": {"id": "acme"},
            "devices": [{"name": "fgt", "ip": "10.0.0.9", "vendor": "fortinet", "product": "fortigate"}],
            "vendors": [
                {"name": "fortinet", "latice_status": "sent", "appliance_api": True, "credential_env": "FGT",
                 "api_cert_sha256": "aa"},
                {"name": "sophos", "host": "10.0.0.8", "appliance_api": True, "username": "api",
                 "api_check_hostname": False, "api_ca_bundle": "ca.pem"},
            ],
        }
    )
    rows = {v["name"]: v for v in prof["vendors"]}
    assert rows["fortinet"]["appliance_api"] is True and rows["fortinet"]["api_cert_sha256"] == "aa"
    assert rows["sophos"]["username"] == "api" and rows["sophos"]["api_check_hostname"] is False


def test_bad_ca_bundle_returns_error_not_exception(tmp_path):
    res = fv._auth_request({"host": "example.fgt", "api_ca_bundle": str(tmp_path / "missing.pem")},
                           "GET", 443, "/x", {})
    assert res["ok"] is False and res["error"].startswith("tls:ca_bundle")
    out = fv.authenticated_probe(
        {"name": "fortinet", "host": "example.fgt", "appliance_api": True, "api_insecure_tls": True},
        {fv.APPLIANCE_API_FLAG: True},
        fortios=lambda e: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    assert out["appliance_api"]["error"] == "error:RuntimeError"
    assert out["appliance_api"]["adapter"] == "fortios"


# --- authenticated appliance probes -----------------------------------------------------------


def test_authenticated_probe_requires_opt_in_and_authorization(monkeypatch):
    monkeypatch.setenv("FGT_TOKEN", "s3cr3t-token-value")
    entry = {"name": "fortinet", "host": "fw", "appliance_api": True, "credential_env": "FGT_TOKEN",
             "api_insecure_tls": True}
    called = []

    def fake_fortios(e):
        called.append(e)
        return {"version": "7.4.3", "build": "2573"}

    out = fv.authenticated_probe(entry, {}, fortios=fake_fortios)
    assert not called and "skipped" in out["appliance_api"]
    out = fv.authenticated_probe({**entry, "appliance_api": False}, {fv.APPLIANCE_API_FLAG: True},
                                 fortios=fake_fortios)
    assert not called and out == {"credential_env": "FGT_TOKEN"}
    out = fv.authenticated_probe(entry, {fv.APPLIANCE_API_FLAG: True}, fortios=fake_fortios)
    assert called and out["authenticated_version"] == "7.4.3" and out["version_source"] == "appliance_api"
    assert "s3cr3t" not in json.dumps(out)


def test_fortios_status_parses_and_never_echoes_token(monkeypatch):
    monkeypatch.setenv("FGT_TOKEN", "s3cr3t-token-value")
    seen = {}

    def fake_request(entry, method, port, path, headers, body=None):
        seen.update(method=method, port=port, path=path, headers=headers)
        resp = {"version": "v7.6.1", "build": 3410, "results": {"model_name": "FortiGate-100F"}}
        return {"ok": True, "status": 200, "body_snippet": json.dumps(resp)}

    from adapters.fortios import fortios_status

    out = fortios_status({"host": "fw", "credential_env": "FGT_TOKEN", "api_cert_sha256": "ab"},
                         request=fake_request)
    assert seen["path"] == "/api/v2/monitor/system/status" and seen["method"] == "GET"
    assert out["tls"] == "pinned"
    assert out["version"] == "7.6.1" and out["model"] == "FortiGate-100F"
    assert "s3cr3t" not in json.dumps(out)


def test_sfos_status_login_only(monkeypatch):
    monkeypatch.setenv("SFOS_PW", "pw<&>")
    seen = {}

    from urllib.parse import parse_qs
    from adapters.sfos import sfos_status

    def fake_request(entry, method, port, path, headers, body=None):
        seen.update(method=method, port=port, path=path, reqxml=parse_qs(body.decode())["reqxml"][0])
        return {"ok": True, "status": 200,
                "body_snippet": '<Response APIVersion="2105.1"><Login><status>Authentication Successful</status>'
                                "</Login></Response>"}

    out = sfos_status({"host": "xgs", "username": "api", "credential_env": "SFOS_PW"}, request=fake_request)
    assert seen["port"] == 4444 and seen["method"] == "POST"
    assert "<Get>" not in seen["reqxml"] and "<Set" not in seen["reqxml"]
    assert "pw&lt;&amp;&gt;" in seen["reqxml"]
    assert out["version"] == "21.5" and out["api_version"] == "2105.1"
    assert "pw<&>" not in json.dumps(out)


def test_credentials_refused_without_tls_verification(monkeypatch):
    monkeypatch.setenv("FGT_TOKEN", "s3cr3t-token-value")
    from adapters.fortios import fortios_status

    entry = {"host": "example.fgt", "credential_env": "FGT_TOKEN"}
    assert fv.tls_mode(entry) is None
    res = fv._auth_request(entry, "GET", 443, "/x", {"Authorization": "Bearer s3cr3t"})
    assert res["ok"] is False and "tls verification required" in res["error"]
    out = fortios_status(entry)
    assert out["tls"] == "refused" and "error" in out and "s3cr3t" not in json.dumps(out)
    assert fv.tls_mode({"api_ca_bundle": "ca.pem"}) == "ca_bundle"
    assert fv.tls_mode({"api_insecure_tls": True}) == "insecure_opt_in"
    assert fv.tls_mode({"api_insecure_tls": "yes"}) is None


@pytest.mark.parametrize(
    "known, auth, expected",
    [
        ("22.0 MR2", "22.0", "22.0 MR2"),
        ("21.5.0", "21.5", "21.5.0"),
        ("21.0", "21.5", "21.5"),
        ("", "21.5", "21.5"),
        ("7.2.0", "7.6.1", "7.6.1"),
        ("7.6.1", "junk", "7.6.1"),
    ],
)
def test_prefer_version(known, auth, expected):
    assert fv.prefer_version(known, auth) == expected


def test_sfos_api_train_does_not_downgrade_mr_gate(monkeypatch):
    monkeypatch.setitem(fv.ADAPTERS, "sfos", lambda e, request=None: {"version": "22.0"})
    f = fv.assess_vendor(
        {"name": "sophos", "host": "example.xgs", "product": "xgs", "version": "22.0 MR2",
         "appliance_api": True, "username": "api", "credential_env": "X", "api_insecure_tls": True},
        RULES["vendor"], None, {fv.APPLIANCE_API_FLAG: True},
    )
    scored, _ = score_findings([f], RULES)
    assert scored[0]["version_gate"]["met"] is True


def test_assess_vendor_uses_authenticated_version(monkeypatch):
    monkeypatch.setitem(fv.ADAPTERS, "fortios", lambda e, request=None: {"version": "7.6.1"})
    f = fv.assess_vendor(
        {"name": "fortinet", "host": "example.fgt", "product": "fortigate", "version": "7.2.0",
         "appliance_api": True, "credential_env": "FGT_TOKEN", "api_cert_sha256": "ab"},
        RULES["vendor"], None, {fv.APPLIANCE_API_FLAG: True},
    )
    assert f["evidence"]["version"] == "7.6.1"
    assert f["evidence"]["authenticated"]["version_source"] == "appliance_api"


def test_snmp_requires_authorization_and_env():
    entry = {"name": "cisco", "host": "r1", "snmp_v3": {"username": "ro", "auth_env": "A", "priv_env": "P"}}
    out = fv.authenticated_probe(entry, {})
    assert "skipped" in out["snmp_v3"]
    out = fv.authenticated_probe(entry, {fv.SNMP_FLAG: True},
                                 snmp=lambda e: {"sys_descr": "Cisco IOS XE Software, Version 17.9.4a",
                                                 "version": "17.9.4a"})
    assert out["authenticated_version"] == "17.9.4a" and out["version_source"] == "snmp_v3"
    assert "error" in fv._snmp_sysdescr(entry)
    assert fv._sysdescr_version("Cisco Adaptive Security Appliance Version 9.18(3)24") == "9.18(3)24"
