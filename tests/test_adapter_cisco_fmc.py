"""Cisco FMC adapter against recorded responses shaped from the published FMC REST API reference.

Unverified on live hardware: fixtures follow Cisco's documented request/response shapes.
"""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import base64
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(collectors_dir() / "vendor"))

import fingerprint_vendors as fv  # noqa: E402
from adapters import ADAPTERS, cisco_fmc  # noqa: E402
from adapters.ike import ike_tokens  # noqa: E402
from vendor_api_fake import FakeAppliance, assert_no_secrets, fixture  # noqa: E402

DOMAIN = "e276abec-e0f2-11e3-8169-6d9ed49b625f"
TOKEN = "f1c2d3e4-aaaa-bbbb-cccc-access-token-01"
PASSWORD = "Fmc-ReadOnly-P@ss"
BASE = f"/api/fmc_config/v1/domain/{DOMAIN}"


@pytest.fixture(autouse=True)
def _creds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FMC_PW", PASSWORD)


def _entry(**kw) -> dict:
    return {"name": "cisco", "product": "fmc", "host": "fmc.acme.example", "appliance_api": True,
            "username": "pqdisco-ro", "credential_env": "FMC_PW", "api_cert_sha256": "ab" * 32, **kw}


def _fmc(overrides: dict | None = None) -> FakeAppliance:
    routes = {
        ("POST", cisco_fmc.TOKEN_PATH): {"status": 204, "headers": {
            "X-auth-access-token": TOKEN, "X-auth-refresh-token": "refresh-xyz", "DOMAIN_UUID": DOMAIN}},
        ("POST", cisco_fmc.REVOKE_PATH): {"status": 204},
        ("GET", cisco_fmc.SERVER_VERSION_PATH): {"json": fixture("fmc_serverversion.json")},
        ("GET", f"{BASE}/devices/devicerecords?expanded=true&offset=0&limit=1000"):
            {"json": fixture("fmc_devicerecords_page1.json")},
        ("GET", f"{BASE}/devices/devicerecords?expanded=true&offset=2&limit=1000"):
            {"json": fixture("fmc_devicerecords_page2.json")},
        ("GET", f"{BASE}/object/ikev2policies?expanded=true&offset=0&limit=1000"):
            {"json": fixture("fmc_ikev2policies.json")},
        ("GET", f"{BASE}/object/ikev2ipsecproposals?expanded=true&offset=0&limit=1000"):
            {"json": fixture("fmc_ikev2ipsecproposals.json")},
    }
    routes.update(overrides or {})
    return FakeAppliance(routes)


def test_ike_token_normalisation() -> None:
    assert ike_tokens(["AES-GCM-256", "3DES"], ["SHA-384", "SHA", "NULL"], [20, 14, 5]) == [
        "AES-256", "3DES", "SHA-384", "HMAC-SHA1-96", "P-384", "modp2048", "modp1536"]
    assert ike_tokens("SHA-1") == ["HMAC-SHA1-96"] and ike_tokens("SHA-256", "SHA-512") == ["SHA-256", "SHA-512"]
    assert ike_tokens("AES", "AES-GCM", "aes-cbc") == ["AES-128"]
    assert ike_tokens("AES-GMAC-256", "AES-GMAC", "NULL") == []
    assert ike_tokens("aes-cbc-256", "sha384", "MD5") == ["AES-256", "SHA-384", "HMAC-MD5"]


def test_fmc_reads_versions_fleet_and_ike_then_revokes() -> None:
    fake = _fmc()
    out = cisco_fmc.fmc_status(_entry(), request=fake)
    auth = fake.calls[0]
    assert auth["method"] == "POST" and auth["path"] == cisco_fmc.TOKEN_PATH
    assert base64.b64decode(auth["headers"]["Authorization"].split()[1]).decode() == f"pqdisco-ro:{PASSWORD}"
    assert all(c["headers"].get("X-auth-access-token") == TOKEN for c in fake.calls[1:])
    assert fake.calls[-1]["path"] == cisco_fmc.REVOKE_PATH and out["session"] == {"revoked": True}
    assert {c["method"] for c in fake.calls[1:-1]} == {"GET"}

    assert out["manager_version"] == "7.4.2" and out["build"] == "172"
    assert out["version"] == "7.4.2" and out["model"] == "FMC"
    assert [d["host"] for d in out["devices"]] == ["10.0.0.5", "10.20.7.1", "ftd-dc-01.acme.example"]
    assert out["devices"][1] == {"name": "ftd-branch-07", "host": "10.20.7.1", "product": "ftd",
                                 "model": "Cisco Firepower 1010 Threat Defense", "version": "7.2.5",
                                 "mode": "ROUTED"}
    ike = out["ike"]
    assert [p["name"] for p in ike["ikev2_policies"]] == ["Acme-S2S-Phase1", "Legacy-Partner"]
    assert ike["system_defined_skipped"] == 2
    assert out["algorithms"][0] == "IKEv2"
    assert {"AES-256", "3DES", "SHA-384", "HMAC-SHA1-96", "P-384", "modp2048", "modp1536", "AES-128"} <= set(
        out["algorithms"])
    assert [p["name"] for p in ike["ikev2_ipsec_proposals"]] == ["Acme-S2S-Phase2", "Legacy-Partner-P2"]
    assert "P-521" not in out["algorithms"]
    assert_no_secrets(out, TOKEN, PASSWORD, "refresh-xyz", base64.b64encode(f"pqdisco-ro:{PASSWORD}".encode()).decode())


def test_profiled_ftd_takes_its_own_version_from_fmc() -> None:
    out = cisco_fmc.fmc_status(_entry(product="ftd", host="10.0.0.5", api_host="fmc.acme.example"), request=_fmc())
    assert out["version"] == "7.4.1" and out["model"] == "Cisco Firepower 1150 Threat Defense"


def test_unknown_ftd_gets_manager_version_only() -> None:
    out = cisco_fmc.fmc_status(_entry(product="ftd", host="10.9.9.9", api_host="fmc.acme.example"), request=_fmc())
    assert "version" not in out and out["manager_version"] == "7.4.2"


def test_revoke_runs_even_when_reads_fail() -> None:
    fake = _fmc({("GET", cisco_fmc.SERVER_VERSION_PATH): {"status": 500, "text": "boom"}})
    fake.routes = {k: v for k, v in fake.routes.items() if "devicerecords" not in k[1]}
    out = cisco_fmc.fmc_status(_entry(), request=fake)
    assert fake.calls[-1]["path"] == cisco_fmc.REVOKE_PATH and out["session"]["revoked"] is True
    assert out["devices"] == [] and "http 404" in out["devices_error"]
    assert "boom" not in str(out)


def test_missing_domain_still_revokes() -> None:
    fake = _fmc({("POST", cisco_fmc.TOKEN_PATH): {"status": 204, "headers": {"X-auth-access-token": TOKEN}}})
    out = cisco_fmc.fmc_status(_entry(), request=fake)
    assert out["error"] == "no DOMAIN_UUID in token response"
    assert fake.paths("POST")[-1] == cisco_fmc.REVOKE_PATH


def test_failed_login_reports_status_without_session() -> None:
    fake = _fmc({("POST", cisco_fmc.TOKEN_PATH): {"status": 401, "text": "Unauthorized"}})
    out = cisco_fmc.fmc_status(_entry(), request=fake)
    assert out["error"] == "generatetoken: http 401" and "session" not in out
    assert len(fake.calls) == 1


def test_missing_credentials_makes_no_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FMC_PW")
    fake = _fmc()
    assert "credential_env" in cisco_fmc.fmc_status(_entry(), request=fake)["error"] and not fake.calls


def test_collect_end_to_end_emits_fleet_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _fmc()
    monkeypatch.setitem(ADAPTERS, "cisco_fmc", lambda e, request=None: cisco_fmc.fmc_status(e, request=fake))
    profile = {"authorization": {"checklist": {fv.APPLIANCE_API_FLAG: True}},
               "vendors": [_entry(criticality="high")]}
    findings = fv.collect(profile, rules_dir())
    by_host = {f["host"]: f for f in findings}
    assert set(by_host) == {"fmc.acme.example", "10.0.0.5", "10.20.7.1", "ftd-dc-01.acme.example"}
    branch = by_host["10.20.7.1"]
    assert "cisco-7.2.5" in branch["algorithms"] and branch["evidence"]["managed_by"] == "fmc.acme.example"
    assert "3DES" in by_host["fmc.acme.example"]["algorithms"]
    assert_no_secrets(findings, TOKEN, PASSWORD)


def test_collect_refuses_without_tls_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _fmc()
    monkeypatch.setitem(ADAPTERS, "cisco_fmc", lambda e, request=None: cisco_fmc.fmc_status(e, request=fake))
    entry = {k: v for k, v in _entry().items() if k != "api_cert_sha256"}
    findings = fv.collect({"authorization": {"checklist": {fv.APPLIANCE_API_FLAG: True}}, "vendors": [entry]},
                          rules_dir())
    assert len(findings) == 1 and not fake.calls
    assert "tls verification required" in findings[0]["evidence"]["authenticated"]["appliance_api"]["skipped"]
