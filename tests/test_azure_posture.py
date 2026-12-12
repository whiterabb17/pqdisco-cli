from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_AZURE_COLLECTOR = collectors_dir() / "cloud" / "azure"
if str(_AZURE_COLLECTOR) not in sys.path:
    sys.path.insert(0, str(_AZURE_COLLECTOR))

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


from collect_azure_posture import (  # noqa: E402
    CONFIDENCE_ADVISORY,
    CONFIDENCE_CONFIG,
    afd_domain_algorithms,
    app_gateway_algorithms,
    app_service_algorithms,
    certificate_expiry_algorithms,
    collect,
    keyvault_key_algorithms,
    normalize_tls_version,
    parse_afd_custom_domain,
    parse_app_gateway_ssl,
    parse_app_service_config,
    parse_keyvault_certificate,
    parse_keyvault_key_item,
    parse_sql_tde,
    parse_storage_account,
    parse_vpn_gateway,
    storage_algorithms,
    vpn_gateway_algorithms,
)


def test_normalize_tls_version():
    assert normalize_tls_version("1.0") == "TLS1_0"
    assert normalize_tls_version("TLS1_2") == "TLS1_2"
    assert normalize_tls_version("tlsv1_3") == "TLS1_3"
    assert normalize_tls_version("") is None
    assert normalize_tls_version(None) is None


def test_parse_app_service_from_fixture():
    raw = _load("azure_webapp_config.json")
    parsed = parse_app_service_config(raw)
    assert parsed["min_tls_version"] == "TLS1_2"
    assert parsed["ftps_state"] == "Disabled"
    assert parsed["https_only"] is True
    algs = app_service_algorithms(parsed, True)
    assert "TLS1_2" in algs
    assert "FTPS_disabled" in algs
    assert "HTTPS_only" in algs


def test_parse_storage_from_fixture():
    raw = _load("azure_storage_account.json")
    parsed = parse_storage_account(raw)
    algs = storage_algorithms(parsed)
    assert "TLS1_2" in algs
    assert "HTTPS_only" in algs
    assert "encryption_Microsoft.Storage" in algs


def test_parse_keyvault_key_from_fixture():
    raw = _load("azure_keyvault_key.json")
    parsed = parse_keyvault_key_item(raw)
    algs = keyvault_key_algorithms(parsed)
    assert "RSA-HSM" in algs
    assert "RSA-2048" in algs


def test_parse_keyvault_cert_expiry_from_fixture():
    raw = _load("azure_keyvault_cert.json")
    parsed = parse_keyvault_certificate(raw)
    algs = certificate_expiry_algorithms(parsed)
    assert "cert_expired" in algs or "cert_expiring_soon" in algs


def test_parse_app_gateway_from_fixture():
    raw = _load("azure_app_gateway.json")
    parsed = parse_app_gateway_ssl(raw.get("sslPolicy"))
    algs = app_gateway_algorithms(parsed)
    assert "ApplicationGateway" in algs
    assert any(a.startswith("TLS") for a in algs)


def test_parse_vpn_gateway_from_fixture():
    raw = _load("azure_vpn_gateway.json")
    parsed = parse_vpn_gateway(raw)
    algs = vpn_gateway_algorithms(parsed)
    assert "VpnGw2" in algs
    assert "Generation2" in algs


def test_parse_afd_domain_from_fixture():
    raw = _load("azure_afd_domain.json")
    parsed = parse_afd_custom_domain(raw)
    algs = afd_domain_algorithms(parsed)
    assert "TLS1_2" in algs


def test_parse_sql_tde():
    assert parse_sql_tde({"state": "Enabled"})["tde_enabled"] is True
    assert parse_sql_tde({"state": "Disabled"})["tde_enabled"] is False


def test_collect_disabled_profile():
    findings = collect({"azure": {"enabled": False}})
    assert len(findings) == 1
    assert findings[0]["algorithms"] == ["azure_disabled"]
    assert findings[0]["confidence"] == CONFIDENCE_ADVISORY


@patch("collect_azure_posture.probe_entra_login_mlkem", return_value={})
@patch("collect_azure_posture.probe_entra_endpoint")
@patch("collect_azure_posture._az")
@patch("collect_azure_posture.shutil.which", return_value="/usr/bin/az")
def test_collect_enabled_minimal_mock(mock_which, mock_az, mock_endpoint, _mock_mlkem):
    mock_endpoint.return_value = {
        "surface": "cloud",
        "collector": "azure.entra_endpoint",
        "algorithms": ["tls_probe_skipped"],
        "evidence": {},
    }
    def fake_az(args):
        if args[:2] == ["account", "show"]:
            return {"id": "sub-123", "name": "Test Sub"}
        if args[:2] == ["account", "set"]:
            return None
        if args[:2] == ["webapp", "list"]:
            return []
        if args[:2] == ["storage", "account"]:
            return []
        if args[:2] == ["keyvault", "list"]:
            return []
        if args[:2] == ["sql", "server"]:
            return []
        if args[:2] == ["network", "vnet-gateway"]:
            return []
        if args[:2] == ["network", "application-gateway"]:
            return []
        if args[:1] == ["afd"]:
            return []
        if args[:2] == ["network", "front-door"]:
            return []
        if args[:1] == ["cdn"]:
            return []
        return None

    mock_az.side_effect = fake_az
    findings = collect({"azure": {"enabled": True, "subscription_id": "sub-123"}})
    assert any(f.get("collector") == "azure.context" for f in findings)
    assert all(f.get("surface") == "cloud" for f in findings)
    ctx = next(f for f in findings if f["collector"] == "azure.context")
    assert ctx["confidence"] == CONFIDENCE_CONFIG