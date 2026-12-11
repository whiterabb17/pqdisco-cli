"""Appliance adapter registry, guardrails, endpoint resolution and fleet device findings."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(collectors_dir() / "vendor"))

import fingerprint_vendors as fv  # noqa: E402
from adapters import ADAPTERS, adapter_id  # noqa: E402
from adapters.transport import api_host, api_path, api_port, auth_request  # noqa: E402
from pqdisco.profile import expand_profile  # noqa: E402
from pqdisco.score import load_rules  # noqa: E402

RULES = load_rules(rules_dir())
FLAG = {fv.APPLIANCE_API_FLAG: True}


@pytest.fixture
def fake_adapter(monkeypatch: pytest.MonkeyPatch):
    """Register a stand-in adapter under every id so dispatch can be tested before real ones exist."""
    calls: list[dict] = []
    result: dict = {}

    def adapter(entry, request=None):
        calls.append(entry)
        return dict(result)

    for key in ("fortios", "sfos", "cisco_fmc", "cisco_asa", "cisco_restconf", "acronis_cloud", "unifi"):
        monkeypatch.setitem(ADAPTERS, key, adapter)
    return calls, result


@pytest.mark.parametrize("entry,expected", [
    ({"name": "fortigate"}, "fortios"),
    ({"name": "sophos"}, "sfos"),
    ({"name": "cisco", "product": "ftd"}, "cisco_fmc"),
    ({"name": "cisco", "product": "asa"}, "cisco_asa"),
    ({"name": "cisco", "product": "ios-xe"}, "cisco_restconf"),
    ({"name": "cisco", "product": "asa", "api_flavor": "FMC"}, "cisco_fmc"),
    ({"name": "cisco", "product": "nexus"}, None),
    ({"name": "acronis"}, "acronis_cloud"),
    ({"name": "ubiquiti"}, "unifi"),
    ({"name": "palo_alto"}, None),
])
def test_adapter_id_resolution(fake_adapter, entry, expected) -> None:
    assert adapter_id(entry) == expected


def test_unregistered_adapter_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(ADAPTERS, "fortios")
    out = fv.authenticated_probe({"name": "fortinet", "host": "fw", "appliance_api": True,
                                  "api_insecure_tls": True}, FLAG)
    assert "no read-only API adapter" in out["appliance_api"]["skipped"]


@pytest.mark.parametrize("entry,checklist,needle", [
    ({"api_insecure_tls": True}, {}, "authorization.checklist"),
    ({}, FLAG, "tls verification required"),
    ({"api_insecure_tls": "true"}, FLAG, "tls verification required"),
])
def test_guardrails_refuse_before_adapter_runs(fake_adapter, entry, checklist, needle) -> None:
    calls, _ = fake_adapter
    base = {"name": "cisco", "product": "ftd", "host": "ftd1", "appliance_api": True, "api_host": "fmc"}
    out = fv.authenticated_probe({**base, **entry}, checklist)
    assert needle in out["appliance_api"]["skipped"] and not calls


def test_no_appliance_api_opt_in_means_no_call(fake_adapter) -> None:
    calls, _ = fake_adapter
    assert fv.authenticated_probe({"name": "cisco", "product": "ftd", "api_insecure_tls": True}, FLAG) == {}
    assert not calls


def test_result_is_labelled_unverified(fake_adapter) -> None:
    _, result = fake_adapter
    result["version"] = "7.4.1"
    out = fv.authenticated_probe({"name": "cisco", "product": "ftd", "host": "f", "appliance_api": True,
                                  "api_cert_sha256": "ab"}, FLAG)
    api = out["appliance_api"]
    assert api["adapter"] == "cisco_fmc" and "unverified on live hardware" in api["verification"]
    assert out["authenticated_version"] == "7.4.1"


def test_endpoint_resolution() -> None:
    assert api_host({"host": "ftd1", "api_host": "fmc.example"}) == "fmc.example"
    assert api_host({"host": "ftd1"}) == "ftd1"
    cloud = {"host": "acronis", "api_base_url": "https://eu2-cloud.acronis.com:8443/base/"}
    assert (api_host(cloud), api_port(cloud, 443), api_path(cloud, "/api/2/x")) == (
        "eu2-cloud.acronis.com", 8443, "/base/api/2/x")
    assert api_port({"api_port": 4443}, 443) == 4443 and api_path({}, "/p") == "/p"
    res = auth_request({"api_base_url": "http://plain.example", "api_insecure_tls": True}, "GET", 80, "/", {})
    assert res["ok"] is False and "must be https" in res["error"]


def test_profile_carries_adapter_keys() -> None:
    prof = expand_profile({
        "customer": {"id": "acme"},
        "devices": [{"name": "ftd1", "ip": "10.0.0.5", "vendor": "cisco", "product": "ftd", "appliance_api": True,
                     "api_host": "fmc.acme.example", "api_flavor": "fmc", "api_base_url": "https://fmc:443"}],
    })
    row = next(v for v in prof["vendors"] if v["name"] == "cisco")
    assert row["api_host"] == "fmc.acme.example" and row["api_flavor"] == "fmc"
    assert row["api_base_url"] == "https://fmc:443"


def test_fleet_devices_become_vendor_findings(fake_adapter) -> None:
    _, result = fake_adapter
    result.update(
        manager_version="7.4.2",
        algorithms=["IKEv2", "AES-GCM-256", "DH-GROUP-19"],
        devices=[
            {"name": "ftd-edge", "host": "10.0.0.5", "product": "ftd", "model": "FPR-1150", "version": "7.4.1"},
            {"name": "ftd-branch", "host": "10.1.0.5", "product": "ftd", "model": "FPR-1010", "version": "7.2.5",
             "algorithms": ["IKEv2"]},
            {"name": "ftd-dc", "host": "ftd-dc.example", "product": "ftd", "version": "7.4.1"},
            {"name": "no-host"},
        ],
    )
    profile = {
        "authorization": {"checklist": FLAG},
        "vendors": [
            {"name": "cisco", "product": "fmc", "host": "fmc.example", "appliance_api": True,
             "api_insecure_tls": True, "criticality": "high"},
            {"name": "cisco", "product": "ftd", "host": "ftd-dc.example"},
        ],
    }
    findings = fv.collect(profile, rules_dir())
    by_host = {f["host"]: f for f in findings}
    assert set(by_host) == {"fmc.example", "10.0.0.5", "10.1.0.5", "no-host", "ftd-dc.example"}
    assert sum(1 for f in findings if f["host"] == "ftd-dc.example") == 1
    main = by_host["fmc.example"]
    assert {"IKEv2", "AES-GCM-256", "DH-GROUP-19"} <= set(main["algorithms"])
    assert main["evidence"]["authenticated"]["appliance_api"]["device_count"] == 4
    edge = by_host["10.0.0.5"]
    assert edge["surface"] == "vendor" and edge["device_name"] == "ftd-edge"
    assert edge["evidence"]["source"] == "appliance_api_fleet" and edge["evidence"]["managed_by"] == "fmc.example"
    assert "cisco-7.4.1" in edge["algorithms"] and "product:ftd" in edge["algorithms"]
    assert edge["criticality"] == "high"
    assert "IKEv2" in by_host["10.1.0.5"]["algorithms"]


def test_fleet_dedupes_across_managers_and_flags_truncation(fake_adapter, monkeypatch) -> None:
    _, result = fake_adapter
    result["devices"] = [{"name": f"ftd-{i}", "host": f"10.9.0.{i}", "version": "7.4.1"} for i in range(3)]
    monkeypatch.setattr(fv, "_FLEET_LIMIT", 2)
    mgr = {"name": "cisco", "product": "fmc", "appliance_api": True, "api_insecure_tls": True,
           "api_base_url": "https://fmc-cloud.example/api-root"}
    profile = {"authorization": {"checklist": FLAG},
               "vendors": [{**mgr, "host": "fmc-a.example"}, {**mgr, "host": "fmc-b.example"}]}
    findings = fv.collect(profile, rules_dir())
    hosts = [f["host"] for f in findings]
    assert hosts.count("10.9.0.0") == 1 and "10.9.0.2" not in hosts
    api = findings[0]["evidence"]["authenticated"]["appliance_api"]
    assert api["device_count"] == 3 and api["devices_truncated"] is True
    fleet = next(f for f in findings if f["host"] == "10.9.0.0")
    assert fleet["evidence"]["managed_by"] == "fmc-cloud.example"
