"""UniFi Network Integration API adapter against recorded responses shaped from Ubiquiti's published API docs.

Unverified against a live console.
"""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(collectors_dir() / "vendor"))

import fingerprint_vendors as fv  # noqa: E402
from adapters import ADAPTERS, unifi  # noqa: E402
from vendor_api_fake import FakeAppliance, assert_no_secrets, fixture  # noqa: E402

KEY = "unifi-api-key-0123456789abcdef"  # gitleaks:allow (fake test fixture)
P = unifi.DEFAULT_PREFIX + "/v1"
DEFAULT = "88f7af54-98f8-306a-a1c7-c9349722b1f6"
BRANCH = "4c1a9b0e-2f3d-3e44-b5a6-0d1e2f3a4b5c"
FIRMWARE = {
    "6a3f1c2e-0001-4d5e-8f90-a1b2c3d4e5f6": "4.1.13",
    "6a3f1c2e-0002-4d5e-8f90-a1b2c3d4e5f6": "7.1.26",
    "6a3f1c2e-0003-4d5e-8f90-a1b2c3d4e5f6": "6.6.77",
    "9b8c7d6e-0001-4f00-9e00-112233445566": "4.0.21",
}


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_API_KEY", KEY)


def _entry(**kw) -> dict:
    return {"name": "unifi", "host": "udm.acme.example", "product": "udm-pro", "appliance_api": True,
            "api_ca_bundle": "ca.pem", **kw}


def _routes(prefix: str = P) -> dict:
    routes = {
        ("GET", f"{prefix}/info"): {"json": fixture("unifi_info.json")},
        ("GET", f"{prefix}/sites?offset=0&limit={unifi.PAGE_LIMIT}"): {"json": fixture("unifi_sites.json")},
        ("GET", f"{prefix}/sites/{DEFAULT}/devices?offset=0&limit={unifi.PAGE_LIMIT}"):
            {"json": fixture("unifi_devices_default.json")},
        ("GET", f"{prefix}/sites/{BRANCH}/devices?offset=0&limit={unifi.PAGE_LIMIT}"):
            {"json": fixture("unifi_devices_branch.json")},
    }
    detail = fixture("unifi_device_detail.json")
    for site, ids in ((DEFAULT, list(FIRMWARE)[:3]), (BRANCH, list(FIRMWARE)[3:])):
        for did in ids:
            routes[("GET", f"{prefix}/sites/{site}/devices/{did}")] = {
                "json": {**detail, "id": did, "firmwareVersion": FIRMWARE[did]}}
    return routes


def test_reads_info_sites_devices_and_firmware() -> None:
    fake = FakeAppliance(_routes())
    out = unifi.unifi_status(_entry(), request=fake)
    assert all(c["method"] == "GET" for c in fake.calls)
    assert all(c["headers"]["X-API-KEY"] == KEY and "Authorization" not in c["headers"] for c in fake.calls)
    assert out["manager_version"] == "9.1.120" and out["session"] == {"stateless": True}
    assert out["sites"] == ["Default", "Branch 01"]
    assert [(d["host"], d["model"], d["version"]) for d in out["devices"]] == [
        ("udm.acme.example", "UDM Pro", "4.1.13"), ("10.0.0.2", "USW Pro 24 PoE", "7.1.26"),
        ("10.0.0.20", "U6 Pro", "6.6.77"), ("10.1.0.1", "UCG Ultra", "4.0.21")]
    assert out["version"] == "4.1.13" and out["model"] == "UDM Pro"
    assert_no_secrets(out, KEY)


def test_self_hosted_prefix_from_api_base_url() -> None:
    fake = FakeAppliance(_routes("/integration/v1"))
    entry = _entry(host="unifi.acme.example", api_base_url="https://unifi.acme.example:8443/integration")
    out = unifi.unifi_status(entry, request=fake)
    assert out["manager_version"] == "9.1.120" and len(out["devices"]) == 4
    assert {c["port"] for c in fake.calls} == {8443}
    assert "version" not in out


def test_device_paging_by_offset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(unifi, "PAGE_LIMIT", 2)
    devs = fixture("unifi_devices_default.json")["data"]
    routes = _routes()
    routes[("GET", f"{P}/sites/{DEFAULT}/devices?offset=0&limit=2")] = {"json": {"data": devs[:2], "totalCount": 3}}
    routes[("GET", f"{P}/sites/{DEFAULT}/devices?offset=2&limit=2")] = {"json": {"data": devs[2:], "totalCount": 3}}
    routes[("GET", f"{P}/sites/{BRANCH}/devices?offset=0&limit=2")] = {"json": fixture("unifi_devices_branch.json")}
    sites = fixture("unifi_sites.json")["data"]
    routes[("GET", f"{P}/sites?offset=0&limit=2")] = {"json": {"data": sites[:1] * 2, "totalCount": 3}}
    routes[("GET", f"{P}/sites?offset=2&limit=2")] = {"json": {"data": sites[1:], "totalCount": 3}}
    out = unifi.unifi_status(_entry(), request=FakeAppliance(routes))
    assert out["sites"] == ["Default", "Default", "Branch 01"]
    assert "devices_truncated" not in out and "sites_truncated" not in out


def test_site_cap_is_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(unifi, "MAX_SITES", 1)
    fake = FakeAppliance(_routes())
    out = unifi.unifi_status(_entry(), request=fake)
    assert out["sites"] == ["Default"] and out["sites_truncated"] is True
    assert sum(1 for p in fake.paths() if "/sites?" in p) == 1


def test_firmware_detail_cap_counts_calls_not_position(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(unifi, "DETAIL_LIMIT", 1)
    routes = _routes()
    devs = fixture("unifi_devices_default.json")["data"]
    listed = [{**devs[0], "firmwareVersion": "4.1.13"}, devs[1], devs[2]]
    routes[("GET", f"{P}/sites/{DEFAULT}/devices?offset=0&limit={unifi.PAGE_LIMIT}")] = {"json": {"data": listed}}
    routes[("GET", f"{P}/sites?offset=0&limit={unifi.PAGE_LIMIT}")] = {"json": {"data": fixture("unifi_sites.json")["data"][:1]}}
    out = unifi.unifi_status(_entry(), request=FakeAppliance(routes))
    assert [d["version"] for d in out["devices"]] == ["4.1.13", "7.1.26", ""]
    assert out["firmware_detail_truncated"] is True
    monkeypatch.setattr(unifi, "DETAIL_LIMIT", 2)
    out = unifi.unifi_status(_entry(), request=FakeAppliance(routes))
    assert [d["version"] for d in out["devices"]] == ["4.1.13", "7.1.26", "6.6.77"]
    assert "firmware_detail_truncated" not in out


def test_legacy_fallback_without_sending_key() -> None:
    fake = FakeAppliance({("GET", "/proxy/network/status"): {"json": fixture("unifi_legacy_status.json")}})
    out = unifi.unifi_status(_entry(), request=fake)
    assert out["legacy"] is True and out["manager_version"] == "8.0.28" and "error" not in out
    assert "X-API-KEY" not in fake.calls[-1]["headers"]
    fake = FakeAppliance({})
    out = unifi.unifi_status(_entry(), request=fake)
    assert out["legacy"] is True and "integration API not found" in out["error"]


def test_auth_failure_and_missing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeAppliance({("GET", f"{P}/info"): {"status": 401, "json": {"message": "Unauthorized"}}})
    out = unifi.unifi_status(_entry(), request=fake)
    assert out["error"] == "info: http 401" and len(fake.calls) == 1
    monkeypatch.delenv("UNIFI_API_KEY")
    assert "API key" in unifi.unifi_status(_entry(), request=fake)["error"]
    monkeypatch.setenv("OTHER_KEY", KEY)
    out = unifi.unifi_status(_entry(api_token_env="OTHER_KEY"), request=FakeAppliance(_routes()))
    assert out["manager_version"] == "9.1.120"


def test_fleet_findings_and_probe_live_does_not_resend_key(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeAppliance(_routes())
    monkeypatch.setitem(ADAPTERS, "unifi", lambda e, request=None: unifi.unifi_status(e, request=fake))
    profile = {"authorization": {"checklist": {fv.APPLIANCE_API_FLAG: True}},
               "vendors": [_entry(host="203.0.113.60", api_host="udm.acme.example")]}
    with patch.object(fv, "_banner", return_value="error:refused"), \
         patch.object(fv, "_https_get", return_value={"ok": False, "error": "error:refused"}), \
         patch.object(fv, "_auth_request") as legacy_auth:
        findings = fv.collect(profile, rules_dir())
    legacy_auth.assert_not_called()
    main = findings[0]
    assert main["evidence"]["api_token_withheld"].startswith("sent only by the unifi")
    assert main["evidence"]["authenticated"]["appliance_api"]["adapter"] == "unifi"
    assert main["evidence"]["version"] == "4.1.13"
    assert [f["host"] for f in findings[1:]] == ["10.0.0.2", "10.0.0.20", "10.1.0.1"]
    assert all(f["evidence"]["managed_by"] == "udm.acme.example" for f in findings[1:])
    assert all("rot:unifi:no_pqc" in f["algorithms"] for f in findings if "UCG" in f["evidence"].get("model", ""))
    assert_no_secrets(findings, KEY)
