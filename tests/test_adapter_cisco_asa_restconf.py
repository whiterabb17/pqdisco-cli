"""Cisco ASA REST and IOS-XE RESTCONF adapters against recorded responses shaped from Cisco's published docs.

Unverified on live hardware.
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
from adapters import ADAPTERS, cisco_asa, cisco_restconf  # noqa: E402
from pqdisco.score import load_rules, score_findings  # noqa: E402
from vendor_api_fake import FakeAppliance, assert_no_secrets, fixture  # noqa: E402

PASSWORD = "Asa-R3st-P@ss"
TOKEN = "AsaTok3n/abc+def=="  # gitleaks:allow (fake test fixture)
RULES = load_rules(rules_dir())


@pytest.fixture(autouse=True)
def _creds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CISCO_PW", PASSWORD)


def _entry(product: str, **kw) -> dict:
    return {"name": "cisco", "product": product, "host": "10.0.0.1", "appliance_api": True,
            "username": "pqdisco-ro", "credential_env": "CISCO_PW", "api_ca_bundle": "ca.pem", **kw}


# --- ASA REST ---------------------------------------------------------------------------------


def _asa(overrides: dict | None = None) -> FakeAppliance:
    routes = {
        ("POST", cisco_asa.TOKEN_PATH): {"status": 204, "headers": {"X-Auth-Token": TOKEN}},
        ("DELETE", f"{cisco_asa.TOKEN_PATH}/AsaTok3n%2Fabc%2Bdef%3D%3D"): {"status": 204},
        ("GET", cisco_asa.VERSION_PATH): {"json": fixture("asa_version.json")},
        ("GET", cisco_asa.IKEV2_PATH): {"json": fixture("asa_ikev2policies.json")},
    }
    routes.update(overrides or {})
    return FakeAppliance(routes)


def test_asa_version_ike_and_logout() -> None:
    fake = _asa()
    out = cisco_asa.asa_status(_entry("asa"), request=fake)
    assert all(c["headers"]["User-Agent"] == "REST API Agent" for c in fake.calls)
    assert fake.calls[0]["headers"]["Authorization"].startswith("Basic ")
    assert {c["method"] for c in fake.calls[1:-1]} == {"GET"}
    assert fake.calls[-1]["method"] == "DELETE" and out["session"] == {"revoked": True}
    assert out["version"] == "9.16(4)19" and out["model"] == "ASA5516"
    assert "REST API agent" in out["note"]
    assert out["algorithms"][0] == "IKEv2"
    assert {"AES-256", "3DES", "SHA-384", "HMAC-SHA1-96", "P-384", "modp2048", "modp1536"} <= set(out["algorithms"])
    assert_no_secrets(out, PASSWORD, TOKEN, base64.b64encode(f"pqdisco-ro:{PASSWORD}".encode()).decode())


def test_asa_without_ikev2_endpoint_is_best_effort() -> None:
    fake = _asa()
    del fake.routes[("GET", cisco_asa.IKEV2_PATH)]
    out = cisco_asa.asa_status(_entry("asa"), request=fake)
    assert out["version"] == "9.16(4)19" and out["ike"] == {"unavailable": "ikev2policies: http 404"}
    assert "algorithms" not in out and out["session"]["revoked"] is True


def test_asa_login_failure_and_logout_on_errors() -> None:
    fake = _asa({("POST", cisco_asa.TOKEN_PATH): {"status": 401}})
    out = cisco_asa.asa_status(_entry("asa"), request=fake)
    assert out["error"] == "tokenservices: http 401" and len(fake.calls) == 1
    fake = _asa({("GET", cisco_asa.VERSION_PATH): {"status": 500, "text": "internal"}})
    out = cisco_asa.asa_status(_entry("asa"), request=fake)
    assert out["error"] == "version: http 500" and fake.calls[-1]["method"] == "DELETE"


def test_asa_finding_scores_version_gate_and_legacy_ike(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _asa()
    monkeypatch.setitem(ADAPTERS, "cisco_asa", lambda e, request=None: cisco_asa.asa_status(e, request=fake))
    f = fv.assess_vendor(_entry("asa", version="9.12", host="asa.acme.example"), RULES["vendor"], None,
                         {fv.APPLIANCE_API_FLAG: True})
    assert f["evidence"]["version"] == "9.16(4)19"
    assert "3DES" in f["algorithms"] and "cisco-9.16" in f["algorithms"]
    scored, _ = score_findings([f], RULES)
    assert scored[0]["posture"] == "remove"


# --- IOS-XE RESTCONF ------------------------------------------------------------------------


def _restconf(overrides: dict | None = None) -> FakeAppliance:
    routes = {
        ("GET", cisco_restconf.VERSION_PATH): {"json": fixture("restconf_native_version.json")},
        ("GET", cisco_restconf.SYSTEM_PATH): {"json": fixture("restconf_device_system_data.json")},
        ("GET", cisco_restconf.IKEV2_PATH): {"json": fixture("restconf_ikev2_proposal.json")},
        ("GET", cisco_restconf.SSH_PATH): {"json": fixture("restconf_ip_ssh.json")},
    }
    routes.update(overrides or {})
    return FakeAppliance(routes)


def test_restconf_reads_version_ike_and_ssh() -> None:
    fake = _restconf()
    out = cisco_restconf.restconf_status(_entry("ios-xe"), request=fake)
    assert {c["method"] for c in fake.calls} == {"GET"}
    assert all(c["headers"]["Accept"] == "application/yang-data+json" for c in fake.calls)
    assert fake.paths() == [
        "/restconf/data/Cisco-IOS-XE-native:native/version",
        "/restconf/data/Cisco-IOS-XE-device-hardware-oper:device-hardware-data/device-hardware/device-system-data",
        "/restconf/data/Cisco-IOS-XE-native:native/crypto/Cisco-IOS-XE-crypto:ikev2/proposal",
        "/restconf/data/Cisco-IOS-XE-native:native/ip/ssh",
    ]
    assert out["train"] == "17.9" and out["version"] == "17.9.4a"
    assert out["session"] == {"stateless": True}
    names = [p["name"] for p in out["ike"]["ikev2_proposals"]]
    assert names == ["PQ-READY", "LEGACY"]
    assert out["ike"]["ikev2_proposals"][0]["dh_groups"] == [20, 19]
    algs = set(out["algorithms"])
    assert {"IKEv2", "AES-256", "SHA-384", "P-384", "P-256", "AES-128", "3DES", "HMAC-SHA1-96", "HMAC-MD5",
            "modp2048", "dh1024"} <= algs
    assert {"ecdh-sha2-nistp384", "diffie-hellman-group14-sha256", "aes256-gcm"} <= algs
    assert out["ssh"]["version"] == 2
    assert_no_secrets(out, PASSWORD, base64.b64encode(f"pqdisco-ro:{PASSWORD}".encode()).decode())


def test_restconf_falls_back_to_train_and_tolerates_missing_subtrees() -> None:
    fake = _restconf({("GET", cisco_restconf.SYSTEM_PATH): {"status": 404}})
    del fake.routes[("GET", cisco_restconf.IKEV2_PATH)]
    out = cisco_restconf.restconf_status(_entry("ios-xe"), request=fake)
    assert out["version"] == "17.9" and "unavailable" in out["ike"] and "algorithms" in out


def test_restconf_no_version_is_an_error() -> None:
    fake = FakeAppliance({})
    out = cisco_restconf.restconf_status(_entry("ios-xe"), request=fake)
    assert out["error"] == "native/version: http 404" and len(fake.calls) == 2


def test_restconf_dispatch_via_flavor(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _restconf()
    monkeypatch.setitem(ADAPTERS, "cisco_restconf",
                        lambda e, request=None: cisco_restconf.restconf_status(e, request=fake))
    out = fv.authenticated_probe(_entry("isr", api_flavor="restconf"), {fv.APPLIANCE_API_FLAG: True})
    assert out["appliance_api"]["adapter"] == "cisco_restconf" and out["authenticated_version"] == "17.9.4a"
