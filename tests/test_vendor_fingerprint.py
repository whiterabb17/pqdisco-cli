"""Vendor fingerprint collector — live vs profile-only paths (mocked network)."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

_VENDOR = collectors_dir() / "vendor"
if str(_VENDOR) not in sys.path:
    sys.path.insert(0, str(_VENDOR))
from fingerprint_vendors import (  # noqa: E402
    CONFIDENCE_LIVE,
    CONFIDENCE_PROFILE_ONLY,
    assess_vendor,
    collect,
)
from pqdisco.merge import normalize_finding  # noqa: E402


def _roadmaps() -> dict:
    return {
        "unifi": {
            "commitment": "none",
            "next_gates": ["add WG PSK"],
            "enable_now": ["WireGuard PSK"],
        },
        "cisco": {"commitment": "2027", "next_gates": ["PPK"]},
    }


def test_assess_vendor_profile_only_when_host_not_probeable():
    f = assess_vendor(
        {"name": "unifi", "host": "unknown", "product": "udm", "version": "3.2.7"},
        _roadmaps(),
    )
    assert f["confidence"] == CONFIDENCE_PROFILE_ONLY
    assert f["evidence"].get("source") == "profile"
    assert "ssh_banner" not in f["evidence"]


@patch("fingerprint_vendors._https_get")
@patch("fingerprint_vendors._banner")
def test_assess_vendor_live_ssh_banner(mock_banner, mock_https):
    mock_banner.return_value = "SSH-2.0-dropbear_2020.81"
    mock_https.return_value = {"ok": False, "error": "error:timed out"}

    f = assess_vendor(
        {
            "name": "cisco",
            "host": "203.0.113.50",
            "product": "asa",
            "version": "",
            "ssh_port": 22,
        },
        _roadmaps(),
    )
    assert f["confidence"] == CONFIDENCE_LIVE
    assert f["evidence"]["source"] == "live"
    assert "dropbear" in f["evidence"]["ssh_banner"].lower()
    mock_banner.assert_called_once()


@patch("fingerprint_vendors._auth_request")
@patch("fingerprint_vendors._https_get")
@patch("fingerprint_vendors._banner")
def test_unifi_api_uses_env_name_not_secret(mock_banner, mock_https, mock_auth):
    mock_banner.return_value = "error:connection refused"
    mock_https.return_value = {"ok": False, "error": "error:timeout"}
    secret = "super-secret-unifi-key-abc123xyz"

    def _fake_auth(entry, method, port, path, headers, body=None):
        assert headers.get("Authorization") == f"Bearer {secret}"
        if path == "/api/status":
            return {"ok": True, "status": 200, "body_snippet": '{"version":"8.1.0","host":"udm"}'}
        return {"ok": False, "error": "error:timeout"}

    mock_auth.side_effect = _fake_auth

    with patch.dict(os.environ, {"UNIFI_API_KEY": secret}):
        f = assess_vendor(
            {
                "name": "unifi",
                "host": "203.0.113.51",
                "product": "udm",
                "version": "",
                "port": 443,
                "api_token_env": "UNIFI_API_KEY",
                "api_insecure_tls": True,
            },
            _roadmaps(),
            None,
            {"authenticated_appliance_api": True},
        )

    blob = json.dumps(f)
    assert secret not in blob
    assert f["evidence"].get("api_token_env") == "UNIFI_API_KEY"
    assert f["evidence"].get("api_token_present") is True
    assert f["confidence"] == CONFIDENCE_LIVE
    assert mock_auth.called


@pytest.mark.parametrize(
    "extra, checklist, reason",
    [
        ({"api_insecure_tls": True}, {}, "authorization.checklist"),
        ({}, {"authenticated_appliance_api": True}, "tls verification required"),
    ],
)
@patch("fingerprint_vendors._auth_request")
@patch("fingerprint_vendors._https_get")
@patch("fingerprint_vendors._banner")
def test_unifi_token_withheld_without_authorization_or_tls(mock_banner, mock_https, mock_auth,
                                                          extra, checklist, reason):
    mock_banner.return_value = "error:connection refused"
    mock_https.return_value = {"ok": False, "error": "error:timeout"}
    with patch.dict(os.environ, {"UNIFI_API_KEY": "tok-value-123456"}):
        f = assess_vendor(
            {"name": "unifi", "host": "203.0.113.51", "product": "udm", "api_token_env": "UNIFI_API_KEY", **extra},
            _roadmaps(), None, checklist,
        )
    assert not mock_auth.called
    for call in mock_https.call_args_list:
        assert not (call.kwargs.get("headers") or {}).get("Authorization")
    assert reason in f["evidence"]["api_token_withheld"]


@patch("fingerprint_vendors._https_get")
@patch("fingerprint_vendors._banner")
def test_sophos_captures_server_header(mock_banner, mock_https):
    mock_banner.return_value = "error:timeout"
    mock_https.return_value = {
        "ok": True,
        "status": 200,
        "headers": {"Server": "xxxx SFOS 22.0.1234"},
        "body_snippet": "<html></html>",
    }
    f = assess_vendor(
        {
            "name": "sophos",
            "host": "203.0.113.52",
            "product": "xgs",
            "version": "22.0",
            "port": 4444,
        },
        _roadmaps(),
    )
    assert f["confidence"] == CONFIDENCE_LIVE
    servers = f["evidence"].get("server_headers") or []
    assert servers and "SFOS" in servers[0]["server"]


def test_merge_redacts_api_token_keys():
    f = normalize_finding(
        {
            "host": "gw",
            "surface": "vendor",
            "algorithms": ["unifi"],
            "evidence": {
                "api_token": "leaked-token-value",
                "authorization": "Bearer leaked-token-value",
                "api_key": "also-leaked",
            },
            "collector": "vendor.fingerprint",
        }
    )
    ev = f["evidence"]
    assert "leaked-token-value" not in json.dumps(ev)
    assert ev.get("api_token") == "[REDACTED]"
    assert ev.get("api_key") == "[REDACTED]"
    assert ev.get("authorization") == "[REDACTED]"


def test_collect_no_secrets_in_jsonl(tmp_path: Path):
    rules = rules_dir()
    profile = {
        "profile_name": "unit",
        "vendors": [
            {"name": "unifi", "host": "unknown", "product": "udm", "version": "1.0"},
        ],
        "wireguard_configs": [],
    }
    with patch("fingerprint_vendors._probe_live", return_value=({}, False)):
        findings = collect(profile, rules)
    text = "\n".join(json.dumps(x) for x in findings)
    assert "api_token" not in text.lower() or "[REDACTED]" in text
    assert findings[0]["surface"] == "vendor"