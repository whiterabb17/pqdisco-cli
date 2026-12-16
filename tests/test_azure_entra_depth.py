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
    collect,
    collect_entra_apps,
    collect_entra_service_principals,
    entra_credential_algorithms,
    parse_entra_credential_inventory,
    sanitize_entra_key_credential,
    sanitize_entra_password_credential,
)


def test_sanitize_entra_credentials_strips_secrets():
    app = _load("azure_entra_application.json")
    kc = sanitize_entra_key_credential(app["keyCredentials"][1])
    assert "key" not in kc
    assert kc["key_size_bits"] == 2048
    assert "thumbprint_b64" in kc

    pc = sanitize_entra_password_credential(app["passwordCredentials"][0])
    assert "secretText" not in pc
    assert "hint" not in pc  # first characters of the secret
    assert pc["endDateTime"].startswith("2027")


def test_entra_credential_algorithms_from_fixture():
    app = _load("azure_entra_application.json")
    inv = parse_entra_credential_inventory(app, entity_type="application")
    algs = entra_credential_algorithms(inv, warn_days=90)
    assert "EntraAppRegistration" in algs
    assert "entra_cert_expiring_soon" in algs
    assert "RSA-2048" in algs
    assert "entra_weak_app_cert" in algs
    assert "entra_secret_expiring_soon" in algs


def test_entra_service_principal_inventory_fixture():
    sp = _load("azure_entra_service_principal.json")
    inv = parse_entra_credential_inventory(sp, entity_type="service_principal")
    algs = entra_credential_algorithms(inv, warn_days=90)
    assert "EntraServicePrincipal" in algs
    assert "RSA-3072" in algs
    assert "entra_weak_app_cert" not in algs


@patch("collect_azure_posture._graph_list")
@patch("collect_azure_posture._entra_app_detail")
def test_collect_entra_apps_graph_shape(mock_detail, mock_graph):
    app = _load("azure_entra_application.json")
    mock_graph.return_value = [app]
    mock_detail.side_effect = lambda a: a
    findings: list[dict] = []
    collect_entra_apps(findings, limit=5)
    assert len(findings) == 1
    f = findings[0]
    assert f["collector"] == "azure.entra.apps"
    assert f["confidence"] == CONFIDENCE_CONFIG
    creds = f["evidence"]["credentials"]
    assert creds["key_credentials"]
    assert creds["password_credentials"]
    assert "secretText" not in json.dumps(creds)
    for pwd in creds["password_credentials"]:
        assert "secretText" not in pwd


@patch("collect_azure_posture._graph_list")
@patch("collect_azure_posture._entra_sp_detail")
def test_collect_entra_service_principals_graph_shape(mock_detail, mock_graph):
    sp = _load("azure_entra_service_principal.json")
    mock_graph.return_value = [sp]
    mock_detail.side_effect = lambda s: s
    findings: list[dict] = []
    collect_entra_service_principals(findings, limit=5)
    assert len(findings) == 1
    assert findings[0]["collector"] == "azure.entra.service_principals"


@patch("collect_azure_posture._graph_list", return_value=None)
@patch("collect_azure_posture._az")
def test_collect_entra_apps_skip_advisory(mock_az, _mock_graph):
    mock_az.return_value = None
    findings: list[dict] = []
    collect_entra_apps(findings)
    assert findings[0]["algorithms"] == ["EntraAppInventory_skipped"]
    assert findings[0]["confidence"] == CONFIDENCE_ADVISORY


@patch("collect_azure_posture.probe_entra_login_mlkem", return_value={})
@patch("collect_azure_posture.probe_entra_endpoint")
@patch("collect_azure_posture.collect_entra_service_principals")
@patch("collect_azure_posture.collect_entra_apps")
@patch("collect_azure_posture._az")
@patch("collect_azure_posture.shutil.which", return_value="/usr/bin/az")
def test_collect_profile_entra_flags(mock_which, mock_az, mock_apps, mock_sps, mock_endpoint, _mock_mlkem):
    mock_endpoint.return_value = {
        "surface": "cloud",
        "collector": "azure.entra_endpoint",
        "algorithms": ["tls_probe_skipped"],
        "evidence": {},
    }
    def fake_az(args):
        if args[:2] == ["account", "show"]:
            return {"id": "sub"}
        if args[:2] == ["account", "set"]:
            return None
        return []

    mock_az.side_effect = fake_az
    collect(
        {
            "azure": {
                "enabled": True,
                "subscription_id": "sub",
                "check_entra_apps": True,
                "pq_advisory": True,
            }
        }
    )
    mock_apps.assert_called_once()
    mock_sps.assert_called_once()