"""Acronis Cyber Protect Cloud adapter against recorded responses shaped from Acronis's published API docs.

Unverified against a live tenant.
"""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import base64
import sys
from pathlib import Path
from urllib.parse import parse_qs

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(collectors_dir() / "vendor"))

import fingerprint_vendors as fv  # noqa: E402
from adapters import ADAPTERS, acronis_cloud  # noqa: E402
from pqdisco.score import load_rules, score_findings  # noqa: E402
from vendor_api_fake import FakeAppliance, assert_no_secrets, fixture  # noqa: E402

SECRET = "acronis-client-secret-123"
CLIENT = "3b7d0c1e-client-id"
TOKEN = fixture("acronis_token.json")["access_token"]
RULES = load_rules(rules_dir())


@pytest.fixture(autouse=True)
def _creds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACRONIS_SECRET", SECRET)


def _entry(**kw) -> dict:
    return {"name": "acronis", "host": "acronis-cloud.acme.example", "appliance_api": True,
            "api_base_url": "https://eu2-cloud.acronis.com", "username": CLIENT,
            "credential_env": "ACRONIS_SECRET", "api_ca_bundle": "ca.pem", **kw}


POLICIES = f"{acronis_cloud.POLICIES_PATH}?{acronis_cloud.POLICIES_QUERY}"


def _policy_pages() -> dict:
    items = fixture("acronis_policies.json")["items"]
    return {
        ("GET", POLICIES): {"json": {"items": items[:2], "paging": {"cursors": {"after": "cDI="}}}},
        ("GET", f"{POLICIES}&after=cDI%3D"): {"json": {"items": items[2:], "paging": {"cursors": {}}}},
    }


def _cloud(overrides: dict | None = None) -> FakeAppliance:
    routes = {
        ("POST", acronis_cloud.TOKEN_PATH): {"json": fixture("acronis_token.json")},
        ("POST", acronis_cloud.REVOKE_PATH): {"status": 204},
        ("GET", acronis_cloud.AGENTS_PATH): {"json": fixture("acronis_agents_page1.json")},
        ("GET", f"{acronis_cloud.AGENTS_PATH}?after=Y3Vyc29yOjI%3D"): {"json": fixture("acronis_agents_page2.json")},
        **_policy_pages(),
    }
    routes.update(overrides or {})
    return FakeAppliance(routes)


@pytest.mark.parametrize("setting,level", [
    ({"algorithm": "aes256"}, "aes256"), ({"algorithm": "AES-128"}, "aes128"), ("AES192", "aes192"),
    ({"enabled": False}, "none"), ({"algorithm": "none"}, "none"), ({"algorithm": "fancy"}, None), (None, None),
    ({"algorithm": ["none", "aes128", "aes256"]}, None), (["aes128", "aes256"], None),
])
def test_encryption_level(setting, level) -> None:
    assert acronis_cloud.encryption_level(setting) == level


def test_reads_agents_and_plan_encryption_then_revokes() -> None:
    fake = _cloud()
    out = acronis_cloud.acronis_status(_entry(), request=fake)
    login = fake.calls[0]
    assert parse_qs(login["body"].decode()) == {"grant_type": ["client_credentials"]}
    assert base64.b64decode(login["headers"]["Authorization"].split()[1]).decode() == f"{CLIENT}:{SECRET}"
    assert all(c["headers"]["Authorization"] == f"Bearer {TOKEN}" for c in fake.calls[1:-1])
    assert {c["method"] for c in fake.calls[1:-1]} == {"GET"}
    revoke = fake.calls[-1]
    assert revoke["path"] == acronis_cloud.REVOKE_PATH and parse_qs(revoke["body"].decode())["token"] == [TOKEN]
    assert out["session"] == {"revoked": True}

    assert [d["host"] for d in out["devices"]] == ["fs01.acme.example", "sql01.acme.example", "web01.acme.example"]
    assert out["devices"][1]["version"] == "23.08.36132"
    assert out["devices"][0]["model"] == "Microsoft Windows Server 2022 Standard"
    assert {p["name"]: p["encryption"] for p in out["plans"]} == {
        "Servers - daily": "aes256", "Workstations": "none", "Legacy NAS": "aes128",
        "Antimalware only": "not_reported"}
    assert out["algorithms"] == ["acronis_encryption_none", "acronis_encryption_aes128", "acronis_encryption_aes256"]
    assert out["plans_unencrypted"] == 1 and "version" not in out
    assert_no_secrets(out, SECRET, TOKEN, base64.b64encode(f"{CLIENT}:{SECRET}".encode()).decode())


def test_requires_datacenter_url_and_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _cloud()
    entry = {k: v for k, v in _entry().items() if k != "api_base_url"}
    assert "api_base_url" in acronis_cloud.acronis_status(entry, request=fake)["error"]
    monkeypatch.delenv("ACRONIS_SECRET")
    assert "credential_env" in acronis_cloud.acronis_status(_entry(), request=fake)["error"]
    assert not fake.calls


def test_token_failure_and_partial_reads() -> None:
    fake = _cloud({("POST", acronis_cloud.TOKEN_PATH): {"status": 401, "json": {"error": "invalid_client"}}})
    out = acronis_cloud.acronis_status(_entry(), request=fake)
    assert out["error"] == "idp/token: http 401" and len(fake.calls) == 1
    fake = _cloud({("GET", POLICIES): {"status": 403, "text": "forbidden"}})
    out = acronis_cloud.acronis_status(_entry(), request=fake)
    assert out["plans_error"] == "policies: http 403" and len(out["devices"]) == 3
    assert "algorithms" not in out
    assert fake.calls[-1]["path"] == acronis_cloud.REVOKE_PATH
    fake = _cloud({("GET", f"{POLICIES}&after=cDI%3D"): {"status": 500}})
    out = acronis_cloud.acronis_status(_entry(), request=fake)
    assert out["plans_error"] == "policies: http 500"
    assert out["algorithms"] == ["acronis_encryption_none", "acronis_encryption_aes256"]


def test_requests_plan_settings_and_flags_truncation() -> None:
    fake = _cloud()
    acronis_cloud.acronis_status(_entry(), request=fake)
    assert any(c["path"] == POLICIES for c in fake.calls)
    loop = {"json": {"items": [], "paging": {"cursors": {"after": "same"}}}}
    fake = _cloud({("GET", POLICIES): loop, ("GET", f"{POLICIES}&after=same"): loop})
    out = acronis_cloud.acronis_status(_entry(), request=fake)
    assert out["plans_truncated"] is True and "devices_truncated" not in out


def test_unencrypted_plan_scores_remove_and_agents_become_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _cloud()
    monkeypatch.setitem(ADAPTERS, "acronis_cloud", lambda e, request=None: acronis_cloud.acronis_status(e, request=fake))
    findings = fv.collect({"authorization": {"checklist": {fv.APPLIANCE_API_FLAG: True}}, "vendors": [_entry()]},
                          rules_dir())
    hosts = [f["host"] for f in findings]
    assert hosts == ["acronis-cloud.acme.example", "fs01.acme.example", "sql01.acme.example", "web01.acme.example"]
    assert findings[1]["evidence"]["managed_by"] == "eu2-cloud.acronis.com"
    scored, _ = score_findings(findings, RULES)
    main = scored[0]
    assert main["posture"] == "remove"
    assert "backup_encryption_missing" in main["matched_rules"]
    assert_no_secrets(findings, SECRET, TOKEN)


@pytest.mark.parametrize("plan_index,rule", [(0, None), (2, "backup_encryption_below_aes256")])
def test_plan_encryption_scoring(monkeypatch: pytest.MonkeyPatch, plan_index: int, rule: str | None) -> None:
    only = {"items": [fixture("acronis_policies.json")["items"][plan_index]]}
    fake = _cloud({("GET", POLICIES): {"json": only}})
    monkeypatch.setitem(ADAPTERS, "acronis_cloud", lambda e, request=None: acronis_cloud.acronis_status(e, request=fake))
    f = fv.assess_vendor(_entry(), RULES["vendor"], None, {fv.APPLIANCE_API_FLAG: True})
    matched = set(score_findings([f], RULES)[0][0]["matched_rules"])
    flagged = {"backup_encryption_missing", "backup_encryption_below_aes256"} & matched
    assert flagged == ({rule} if rule else set())
