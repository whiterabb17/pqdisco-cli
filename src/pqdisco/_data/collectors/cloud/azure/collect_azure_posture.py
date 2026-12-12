#!/usr/bin/env python3
"""Azure crypto/TLS/key posture collector (read-only; Azure CLI + optional SDK)."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

_ENTRA_KEY_CRED_SAFE = frozenset(
    {"customKeyIdentifier", "displayName", "endDateTime", "keyId", "startDateTime", "type", "usage"}
)
# Graph's passwordCredentials.hint is the first characters of the secret — never export it.
_ENTRA_PASSWORD_CRED_SAFE = frozenset({"displayName", "endDateTime", "keyId", "startDateTime"})

_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_ROOT / "orchestrator"))
from pqdisco import certinfo  # noqa: E402
from pqdisco.artifacts import ms_ipsec_tokens  # noqa: E402
from pqdisco.schema import dumps_jsonl, make_finding  # noqa: E402

_KV_CURVE_TOKENS = {"P-256": "P-256", "P-384": "P-384", "P-521": "P-521", "P-256K": "secp256k1"}

CONFIDENCE_CONFIG = 0.85
CONFIDENCE_ADVISORY = 0.4

_TLS_VERSION_MAP = {
    "1.0": "TLS1_0",
    "1.1": "TLS1_1",
    "1.2": "TLS1_2",
    "1.3": "TLS1_3",
    "tls10": "TLS1_0",
    "tls11": "TLS1_1",
    "tls12": "TLS1_2",
    "tls13": "TLS1_3",
    "tlsv1_0": "TLS1_0",
    "tlsv1_1": "TLS1_1",
    "tlsv1_2": "TLS1_2",
    "tlsv1_3": "TLS1_3",
}


def normalize_tls_version(raw: str | None) -> str | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    key = s.lower().replace(" ", "").replace("-", "")
    key_compact = key.replace("_", "")
    if key in _TLS_VERSION_MAP:
        return _TLS_VERSION_MAP[key]
    if key_compact in _TLS_VERSION_MAP:
        return _TLS_VERSION_MAP[key_compact]
    if key.startswith("tls"):
        tail = key[3:].lstrip("v").replace("_", ".")
        if tail in _TLS_VERSION_MAP:
            return _TLS_VERSION_MAP[tail]
    m = re.match(r"^tlsv?(\d)[._](\d)$", key.replace(" ", ""))
    if m:
        return _TLS_VERSION_MAP.get(f"{m.group(1)}.{m.group(2)}")
    m = re.match(r"^(\d)[._](\d)$", key)
    if m:
        return _TLS_VERSION_MAP.get(f"{m.group(1)}.{m.group(2)}")
    m = re.match(r"^(\d)\.(\d)$", s)
    if m:
        return _TLS_VERSION_MAP.get(f"{m.group(1)}.{m.group(2)}")
    return s


def _microsoft_extra() -> dict[str, Any]:
    return {"vendor_name": "microsoft"}


def _cloud_finding(
    *,
    host: str,
    algorithms: list[str],
    evidence: dict[str, Any],
    collector: str,
    key: str,
    confidence: float = CONFIDENCE_CONFIG,
) -> dict[str, Any]:
    return make_finding(
        host=host,
        surface="cloud",
        algorithms=algorithms,
        evidence=evidence,
        collector=collector,
        key=key,
        confidence=confidence,
        extra=_microsoft_extra(),
    )


def parse_app_service_config(site_config: dict[str, Any] | None) -> dict[str, Any]:
    """Extract TLS/HTTPS posture from webapp config show JSON."""
    cfg = site_config or {}
    min_tls = normalize_tls_version(cfg.get("minTlsVersion"))
    return {
        "min_tls_version": min_tls,
        "ftps_state": (cfg.get("ftpsState") or "").strip() or None,
        "https_only": cfg.get("httpsOnly"),
        "scm_min_tls": normalize_tls_version(cfg.get("scmMinTlsVersion")),
        "http20_enabled": cfg.get("http20Enabled"),
    }


def app_service_algorithms(parsed: dict[str, Any], https_only: bool | None) -> list[str]:
    algs: list[str] = ["AppService"]
    if parsed.get("min_tls_version"):
        algs.append(str(parsed["min_tls_version"]))
    elif https_only is False:
        algs.append("TLS_unknown")
    ftps = (parsed.get("ftps_state") or "").lower()
    if ftps == "disabled":
        algs.append("FTPS_disabled")
    elif ftps:
        algs.append(f"FTPS_{ftps}")
    if https_only is True:
        algs.append("HTTPS_only")
    elif https_only is False:
        algs.append("HTTP_allowed")
    return algs


def parse_storage_account(account: dict[str, Any]) -> dict[str, Any]:
    enc = account.get("encryption") or {}
    services = enc.get("services") or {}
    blob = (services.get("blob") or {}).get("enabled")
    file_ = (services.get("file") or {}).get("enabled")
    return {
        "https_only": account.get("enableHttpsTrafficOnly"),
        "key_source": enc.get("keySource"),
        "blob_encryption": blob,
        "file_encryption": file_,
        "minimum_tls": normalize_tls_version(account.get("minimumTlsVersion")),
    }


def storage_algorithms(parsed: dict[str, Any]) -> list[str]:
    algs: list[str] = ["AzureStorage"]
    if parsed.get("minimum_tls"):
        algs.append(str(parsed["minimum_tls"]))
    if parsed.get("https_only") is True:
        algs.append("HTTPS_only")
    elif parsed.get("https_only") is False:
        algs.append("HTTP_allowed")
    ks = parsed.get("key_source")
    if ks:
        algs.append(f"encryption_{ks}")
    return algs


def parse_keyvault_key_item(key: dict[str, Any]) -> dict[str, Any]:
    kty = key.get("kty") or ""
    attrs = key.get("attributes") or {}
    hsm = kty.upper().endswith("-HSM") or attrs.get("hsmPlatform")
    size = key.get("key_size") or key.get("keySize")
    jwk = key.get("key") if isinstance(key.get("key"), dict) else {}
    return {
        "name": key.get("kid", "").split("/")[-1] or key.get("name"),
        "kty": kty,
        "crv": key.get("crv") or jwk.get("crv"),
        "hsm": bool(hsm),
        "enabled": attrs.get("enabled"),
        "key_size": size,
        "exportable": attrs.get("exportable"),
    }


def keyvault_key_algorithms(parsed: dict[str, Any]) -> list[str]:
    algs: list[str] = ["KeyVault"]
    kty = parsed.get("kty") or "unknown"
    algs.append(kty)
    if parsed.get("hsm"):
        if "HSM" not in kty.upper():
            algs.append("RSA-HSM")
    size = parsed.get("key_size")
    if size and "RSA" in kty.upper():
        algs.append(f"RSA-{size}")
    elif "RSA" in kty.upper() and not size:
        algs.append("RSA")
    crv = str(parsed.get("crv") or "")
    if kty.upper().startswith("EC") and crv:
        algs.append(_KV_CURVE_TOKENS.get(crv.upper(), crv))
    if parsed.get("enabled") is False:
        algs.append("disabled")
    return algs


def parse_keyvault_certificate(cert: dict[str, Any], detail: dict[str, Any] | None = None) -> dict[str, Any]:
    """List row (+ optional ``az keyvault certificate show`` detail: policy + public ``cer``)."""
    attrs = cert.get("attributes") or {}
    expires = attrs.get("expires")
    out: dict[str, Any] = {
        "name": cert.get("id", "").split("/")[-1] or cert.get("name"),
        "expires": expires,
        "enabled": attrs.get("enabled"),
    }
    if not isinstance(detail, dict):
        return out
    policy = detail.get("policy") or {}
    kp = policy.get("keyProperties") or policy.get("key_properties") or {}
    xp = policy.get("x509CertificateProperties") or policy.get("x509_certificate_properties") or {}
    issuer = policy.get("issuerParameters") or policy.get("issuer_parameters") or {}
    out["policy"] = {
        k: v
        for k, v in {
            "key_type": kp.get("keyType") or kp.get("key_type"),
            "key_size": kp.get("keySize") or kp.get("key_size"),
            "curve": kp.get("curve"),
            "exportable": kp.get("exportable"),
            "reuse_key": kp.get("reuseKey") if "reuseKey" in kp else kp.get("reuse_key"),
            "ekus": xp.get("ekus"),
            "subject": xp.get("subject"),
            "validity_months": xp.get("validityInMonths") or xp.get("validity_in_months"),
            "issuer": issuer.get("name"),
        }.items()
        if v not in (None, "", [])
    }
    cer = detail.get("cer")
    if isinstance(cer, str) and cer:
        try:
            desc = certinfo.describe_der(base64.b64decode(cer))
            out["x509"] = certinfo.compact(desc)
            out["x509"]["role"] = certinfo.cert_role(desc)
        except Exception as exc:  # noqa: BLE001
            out["x509_error"] = str(exc)
    return out


def certificate_key_tokens(parsed: dict[str, Any]) -> list[str]:
    """Key/signature tokens from the parsed certificate (x509 preferred, else policy)."""
    x = parsed.get("x509") or {}
    if x.get("key_algorithm"):
        return certinfo.cert_tokens(x)
    pol = parsed.get("policy") or {}
    kty = str(pol.get("key_type") or "").upper()
    if kty.startswith("RSA") and pol.get("key_size"):
        return [f"RSA-{pol['key_size']}"]
    if kty.startswith("EC") and pol.get("curve"):
        return [_KV_CURVE_TOKENS.get(str(pol["curve"]).upper(), str(pol["curve"]))]
    return []


def _parse_iso_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, tz=timezone.utc)
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def expiry_status_tokens(
    expires: Any,
    *,
    warn_days: int = 90,
    prefix: str = "cert",
) -> list[str]:
    """Map an expiry timestamp to cert_* or entra_secret_* posture tokens."""
    dt = _parse_iso_datetime(expires)
    if dt is None:
        return [f"{prefix}_expiry_unknown"]
    days = (dt - datetime.now(timezone.utc)).days
    if days < 0:
        return [f"{prefix}_expired"]
    if days <= warn_days:
        soon = "entra_cert_expiring_soon" if prefix == "entra_cert" else f"{prefix}_expiring_soon"
        return [soon]
    return [f"{prefix}_ok"]


def certificate_expiry_algorithms(parsed: dict[str, Any], *, warn_days: int = 90) -> list[str]:
    algs: list[str] = ["KeyVaultCertificate", *certificate_key_tokens(parsed)]
    exp = parsed.get("expires")
    if not exp:
        algs.append("expiry_unknown")
        return algs
    algs.extend(expiry_status_tokens(exp, warn_days=warn_days, prefix="cert"))
    return algs


def _rsa_bits_from_cert_b64(cert_b64: str | None) -> int | None:
    """Derive RSA modulus size from a base64-encoded X.509 certificate (public material only)."""
    if not cert_b64 or not isinstance(cert_b64, str):
        return None
    try:
        from cryptography import x509  # type: ignore
        from cryptography.hazmat.primitives.asymmetric import rsa  # type: ignore

        der = base64.b64decode(cert_b64)
        cert = x509.load_der_x509_certificate(der)
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            return pub.key_size
    except Exception:
        return None
    return None


def sanitize_entra_key_credential(cred: dict[str, Any]) -> dict[str, Any]:
    """Strip secret/private material; retain thumbprint and lifetime metadata."""
    safe = {k: cred[k] for k in _ENTRA_KEY_CRED_SAFE if k in cred}
    cki = cred.get("customKeyIdentifier")
    if isinstance(cki, str) and cki.strip():
        safe["thumbprint_b64"] = cki.strip()
        try:
            thumb_bytes = base64.b64decode(cki + "==")
            safe["thumbprint_hex"] = thumb_bytes.hex()
        except Exception:
            pass
    bits = cred.get("keySizeBits") or cred.get("key_size_bits")
    pub = cred.get("key")
    if isinstance(pub, str) and pub:
        try:
            desc = certinfo.describe_der(base64.b64decode(pub))
            if not desc.get("parse_error"):
                safe["x509"] = {
                    k: v
                    for k, v in certinfo.compact(desc).items()
                    if k in ("subject", "not_after", "signature_algorithm", "key_algorithm", "key_size", "curve", "sha256")
                }
        except Exception:  # noqa: BLE001
            pass
    if bits is None:
        bits = _rsa_bits_from_cert_b64(pub)
    if bits is not None:
        try:
            safe["key_size_bits"] = int(bits)
        except (TypeError, ValueError):
            pass
    return safe


def sanitize_entra_password_credential(cred: dict[str, Any]) -> dict[str, Any]:
    safe = {k: cred[k] for k in _ENTRA_PASSWORD_CRED_SAFE if k in cred}
    return safe


def parse_federated_credentials(rows: Any) -> list[dict[str, Any]]:
    """Workload identity federation trusts (issuer/subject/audiences only — no secrets exist here)."""
    out = []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict):
            out.append({k: r.get(k) for k in ("name", "issuer", "subject", "audiences") if r.get(k) not in (None, "")})
    return out


def parse_entra_credential_inventory(
    entity: dict[str, Any],
    *,
    entity_type: str,
    federated: Any = None,
) -> dict[str, Any]:
    key_rows = entity.get("keyCredentials") or entity.get("key_credentials") or []
    pwd_rows = entity.get("passwordCredentials") or entity.get("password_credentials") or []
    inv = {
        "entity_type": entity_type,
        "app_id": entity.get("appId") or entity.get("app_id"),
        "object_id": entity.get("id") or entity.get("object_id"),
        "display_name": entity.get("displayName") or entity.get("display_name"),
        "key_credentials": [sanitize_entra_key_credential(k) for k in key_rows if isinstance(k, dict)],
        "password_credentials": [
            sanitize_entra_password_credential(p) for p in pwd_rows if isinstance(p, dict)
        ],
    }
    sso = entity.get("preferredSingleSignOnMode")
    if sso:
        inv["preferred_sso_mode"] = sso
    thumb = entity.get("preferredTokenSigningKeyThumbprint")
    if thumb:
        inv["token_signing_thumbprint"] = thumb
    fed = parse_federated_credentials(federated)
    if fed:
        inv["federated_credentials"] = fed
    return inv


def entra_is_token_signing(inventory: dict[str, Any]) -> bool:
    if str(inventory.get("preferred_sso_mode") or "").lower() == "saml" or inventory.get("token_signing_thumbprint"):
        return True
    return any(str(k.get("usage") or "").lower() == "sign" for k in inventory.get("key_credentials") or [])


def entra_credential_algorithms(inventory: dict[str, Any], *, warn_days: int = 90) -> list[str]:
    algs: list[str] = ["EntraCredential"]
    et = inventory.get("entity_type")
    if et == "application":
        algs.append("EntraAppRegistration")
    elif et == "service_principal":
        algs.append("EntraServicePrincipal")

    for kc in inventory.get("key_credentials") or []:
        algs.extend(expiry_status_tokens(kc.get("endDateTime"), warn_days=warn_days, prefix="entra_cert"))
        bits = kc.get("key_size_bits")
        if isinstance(bits, int) and bits > 0:
            if bits < 3072:
                algs.append(f"RSA-{bits}")
                algs.append("entra_weak_app_cert")
            else:
                algs.append(f"RSA-{bits}")
        elif (kc.get("type") or "").lower().startswith("asymmetric"):
            x = kc.get("x509") or {}
            if x.get("key_algorithm") in ("EC", "Ed25519"):
                algs.append(certinfo.key_token(x))
            else:
                algs.append("entra_cert_keysize_unknown")
        sig = (kc.get("x509") or {}).get("signature_algorithm")
        if sig:
            algs.append(str(sig))

    if entra_is_token_signing(inventory):
        algs.append("saml_token_signing")
    if inventory.get("federated_credentials"):
        algs.append("EntraFederatedCredential")

    for pc in inventory.get("password_credentials") or []:
        algs.extend(expiry_status_tokens(pc.get("endDateTime"), warn_days=warn_days, prefix="entra_secret"))

    deduped: list[str] = []
    seen: set[str] = set()
    for a in algs:
        if a not in seen:
            seen.add(a)
            deduped.append(a)
    return deduped


def parse_sql_tde(tde: dict[str, Any] | None) -> dict[str, Any]:
    t = tde or {}
    state = t.get("state") or t.get("status")
    return {"tde_enabled": str(state).lower() in {"enabled", "on", "true"} if state else None, "raw": state}


def parse_vpn_gateway(gw: dict[str, Any]) -> dict[str, Any]:
    sku = gw.get("sku") or {}
    return {
        "name": gw.get("name"),
        "sku_name": sku.get("name"),
        "sku_tier": sku.get("tier"),
        "vpn_gateway_generation": gw.get("vpnGatewayGeneration"),
        "active_active": gw.get("activeActive"),
    }


def vpn_gateway_algorithms(parsed: dict[str, Any]) -> list[str]:
    algs: list[str] = ["VpnGateway"]
    if parsed.get("sku_name"):
        algs.append(str(parsed["sku_name"]))
    gen = parsed.get("vpn_gateway_generation")
    if gen:
        algs.append(str(gen))
    return algs


_VPN_POLICY_FIELDS = ("ikeEncryption", "ikeIntegrity", "dhGroup", "ipsecEncryption", "ipsecIntegrity", "pfsGroup",
                      "saLifeTimeSeconds", "saDataSizeKilobytes")


def parse_vpn_connection(conn: dict[str, Any]) -> dict[str, Any]:
    """Site-to-site connection IPsec/IKE policy. ``sharedKey`` is never read or exported."""
    policies = [
        {k: p.get(k) for k in _VPN_POLICY_FIELDS if p.get(k) is not None}
        for p in (conn.get("ipsecPolicies") or [])
        if isinstance(p, dict)
    ]
    return {
        "name": conn.get("name"),
        "connection_type": conn.get("connectionType"),
        "protocol": conn.get("connectionProtocol"),
        "policy_based_selectors": conn.get("usePolicyBasedTrafficSelectors"),
        "custom_policy": bool(policies),
        "ipsec_policies": policies,
    }


def vpn_connection_algorithms(parsed: dict[str, Any]) -> list[str]:
    algs = ["IKE", "AzureVpnConnection"]
    if parsed.get("protocol"):
        algs.append(str(parsed["protocol"]))
    if parsed["custom_policy"]:
        vals = [v for p in parsed["ipsec_policies"] for k, v in p.items() if not k.startswith("sa")]
        algs.extend(ms_ipsec_tokens(vals))
    else:
        # Azure's default IKE offer list still includes DHGroup2 / SHA1 proposals.
        algs.extend(["azure_default_ipsec_policy", "dh1024", "HMAC-SHA1-96"])
    if str(parsed.get("protocol") or "").upper() == "IKEV1":
        algs.append("IKEv1")
    return algs


def parse_app_gateway_ssl(ssl_policy: dict[str, Any] | None) -> dict[str, Any]:
    p = ssl_policy or {}
    min_proto = p.get("minProtocolVersion") or p.get("minProtocol")
    norm = None
    if min_proto:
        proto_s = str(min_proto)
        if proto_s.upper().startswith("TLSV"):
            proto_s = proto_s[4:]
        norm = normalize_tls_version(proto_s)
    return {
        "policy_type": p.get("policyType"),
        "min_protocol": norm or (str(min_proto) if min_proto else None),
        "cipher_suites": p.get("cipherSuites") or [],
    }


def app_gateway_algorithms(parsed: dict[str, Any]) -> list[str]:
    algs: list[str] = ["ApplicationGateway"]
    mp = parsed.get("min_protocol")
    if mp:
        algs.append(str(mp))
    elif parsed.get("policy_type"):
        algs.append(f"sslPolicy_{parsed['policy_type']}")
    return algs


def parse_afd_custom_domain(domain: dict[str, Any]) -> dict[str, Any]:
    tls = domain.get("tlsSettings") or domain.get("properties", {}).get("tlsSettings") or {}
    min_tls = tls.get("minimumTlsVersion") or domain.get("minimumTlsVersion")
    return {
        "host_name": domain.get("hostName") or domain.get("name"),
        "min_tls": normalize_tls_version(min_tls),
        "certificate_type": tls.get("certificateType"),
    }


def afd_domain_algorithms(parsed: dict[str, Any]) -> list[str]:
    algs: list[str] = ["AzureFrontDoor"]
    if parsed.get("min_tls"):
        algs.append(str(parsed["min_tls"]))
    else:
        algs.append("TLS_policy_unknown")
    return algs


def parse_cdn_endpoint_tls(endpoint: dict[str, Any]) -> dict[str, Any]:
    custom = endpoint.get("customHttpsProvisioningState")
    return {
        "name": endpoint.get("name"),
        "custom_https": custom,
        "is_https_allowed": endpoint.get("isHttpAllowed"),
        "is_https_allowed_flag": endpoint.get("isHttpsAllowed"),
    }


def _az(args: list[str]) -> Any:
    if not shutil.which("az"):
        return None
    try:
        out = subprocess.check_output(
            ["az", *args, "-o", "json"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=180,
            env=os.environ.copy(),
        )
        return json.loads(out) if out.strip() else None
    except Exception:
        return None


def _resource_groups(az_cfg: dict[str, Any]) -> list[str] | None:
    rg = az_cfg.get("resource_group")
    rgs = az_cfg.get("resource_groups")
    if isinstance(rg, str) and rg.strip():
        return [rg.strip()]
    if isinstance(rgs, list) and rgs:
        return [str(x).strip() for x in rgs if str(x).strip()]
    return None


def _auth_context(az_cfg: dict[str, Any]) -> dict[str, Any]:
    if os.environ.get("AZURE_CLIENT_ID") and os.environ.get("AZURE_CLIENT_SECRET"):
        return {"auth": "service_principal_env", "client_id_set": True}
    if az_cfg.get("tenant_id"):
        return {"auth": "azure_cli_or_default_credential", "tenant_id": az_cfg["tenant_id"]}
    return {"auth": "azure_cli_or_default_credential"}


def _subscription_id(az_cfg: dict[str, Any]) -> str | None:
    sub = (az_cfg.get("subscription_id") or "").strip()
    if sub:
        return sub
    acct = _az(["account", "show"])
    if isinstance(acct, dict):
        return str(acct.get("id") or "") or None
    return None


def _ensure_subscription(sub: str | None) -> None:
    if sub:
        _az(["account", "set", "--subscription", sub])


def probe_entra_endpoint() -> dict[str, Any]:
    sys.path.insert(0, str(_ROOT / "collectors" / "network"))
    from tls_ssh_probe import probe_tls  # type: ignore

    f = probe_tls("login.microsoftonline.com", 443, sni="login.microsoftonline.com")
    f["vendor_name"] = "microsoft"
    f["surface"] = "cloud"
    f["collector"] = "azure.entra_endpoint"
    f["evidence"] = dict(f.get("evidence") or {})
    f["evidence"]["note"] = "Entra login endpoint TLS probe (classical stack until platform PQ rollout)"
    if "confidence" not in f or f["confidence"] > CONFIDENCE_CONFIG:
        f["confidence"] = CONFIDENCE_CONFIG
    return f


def _list_with_rg(
    list_fn: Callable[[str | None], list[dict[str, Any]]],
    rgs: list[str] | None,
) -> list[dict[str, Any]]:
    if not rgs:
        return list_fn(None)
    merged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rg in rgs:
        for item in list_fn(rg):
            iid = str(item.get("id") or item.get("name") or "")
            if iid and iid in seen:
                continue
            if iid:
                seen.add(iid)
            merged.append(item)
    return merged


def collect_app_services(
    az_cfg: dict[str, Any],
    rgs: list[str] | None,
    findings: list[dict[str, Any]],
    limit: int = 50,
) -> None:
    def list_apps(rg: str | None) -> list[dict[str, Any]]:
        args = ["webapp", "list"]
        if rg:
            args.extend(["--resource-group", rg])
        data = _az(args)
        return data if isinstance(data, list) else []

    apps = _list_with_rg(list_apps, rgs)[:limit]
    for app in apps:
        name = app.get("name") or ""
        rg = (app.get("resourceGroup") or "").strip()
        host = app.get("defaultHostName") or name or "webapp"
        cfg = _az(["webapp", "config", "show", "--name", name, "--resource-group", rg]) if name and rg else None
        parsed = parse_app_service_config(cfg if isinstance(cfg, dict) else None)
        https_only = app.get("httpsOnly") if app.get("httpsOnly") is not None else parsed.get("https_only")
        hostnames: list[str] = []
        for hn in app.get("hostNames") or []:
            if hn:
                hostnames.append(str(hn))
        algs = app_service_algorithms(parsed, https_only if isinstance(https_only, bool) else None)
        findings.append(
            _cloud_finding(
                host=str(host),
                algorithms=algs,
                evidence={
                    "resource_id": app.get("id"),
                    "resource_group": rg,
                    "config": parsed,
                    "custom_domains": hostnames,
                    "state": app.get("state"),
                    "source": "az_webapp_config" if cfg else "az_webapp_list",
                },
                collector="azure.app_service",
                key=str(app.get("id") or host),
            )
        )


def collect_storage(
    az_cfg: dict[str, Any],
    rgs: list[str] | None,
    findings: list[dict[str, Any]],
    limit: int = 50,
) -> None:
    def list_accounts(rg: str | None) -> list[dict[str, Any]]:
        args = ["storage", "account", "list"]
        if rg:
            args.extend(["--resource-group", rg])
        data = _az(args)
        return data if isinstance(data, list) else []

    accounts = _list_with_rg(list_accounts, rgs)[:limit]
    for acc in accounts:
        parsed = parse_storage_account(acc)
        name = acc.get("name") or "storage"
        findings.append(
            _cloud_finding(
                host=str(name),
                algorithms=storage_algorithms(parsed),
                evidence={
                    "resource_id": acc.get("id"),
                    "encryption": parsed,
                    "source": "az_storage_account_list",
                },
                collector="azure.storage",
                key=str(acc.get("id") or name),
            )
        )


def collect_key_vaults(
    az_cfg: dict[str, Any],
    rgs: list[str] | None,
    findings: list[dict[str, Any]],
    limit: int = 30,
) -> None:
    def list_vaults(rg: str | None) -> list[dict[str, Any]]:
        args = ["keyvault", "list"]
        if rg:
            args.extend(["--resource-group", rg])
        data = _az(args)
        return data if isinstance(data, list) else []

    vaults = _list_with_rg(list_vaults, rgs)[:limit]
    for v in vaults:
        vname = v.get("name") or "keyvault"
        findings.append(
            _cloud_finding(
                host=str(vname),
                algorithms=["KeyVault", "vault_inventory"],
                evidence={
                    "resource_id": v.get("id"),
                    "sku": v.get("sku"),
                    "enable_rbac_authorization": v.get("properties", {}).get("enableRbacAuthorization")
                    if isinstance(v.get("properties"), dict)
                    else v.get("enableRbacAuthorization"),
                    "source": "az_keyvault_list",
                },
                collector="azure.key_vault",
                key=str(v.get("id") or vname),
            )
        )
        keys = _az(["keyvault", "key", "list", "--vault-name", vname]) or []
        if isinstance(keys, list):
            for key in keys[:40]:
                detail = _az(["keyvault", "key", "show", "--vault-name", vname, "--name", key.get("kid", "").split("/")[-1]])
                merged = dict(key)
                if isinstance(detail, dict):
                    merged.update(detail)
                    n_len = None
                    key_jwk = detail.get("key") or {}
                    if isinstance(key_jwk.get("n"), str):
                        try:
                            raw = base64.urlsafe_b64decode(key_jwk["n"] + "==")
                            n_len = len(raw) * 8
                        except Exception:
                            n_len = None
                    if n_len:
                        merged["key_size"] = n_len
                parsed_key = parse_keyvault_key_item(merged)
                findings.append(
                    _cloud_finding(
                        host=f"{vname}/{parsed_key.get('name') or 'key'}",
                        algorithms=keyvault_key_algorithms(parsed_key),
                        evidence={"vault": vname, "key": parsed_key, "source": "az_keyvault_key"},
                        collector="azure.key_vault.key",
                        key=f"{v.get('id')}|key|{parsed_key.get('name')}",
                    )
                )
        certs = _az(["keyvault", "certificate", "list", "--vault-name", vname]) or []
        if isinstance(certs, list):
            for cert in certs[:40]:
                cname = cert.get("id", "").split("/")[-1] or cert.get("name") or ""
                detail = _az(["keyvault", "certificate", "show", "--vault-name", vname, "--name", cname]) if cname else None
                parsed_cert = parse_keyvault_certificate(cert, detail if isinstance(detail, dict) else None)
                ev: dict[str, Any] = {"vault": vname, "certificate": parsed_cert, "source": "az_keyvault_certificate"}
                x = parsed_cert.get("x509") or {}
                if x.get("role") in {"root", "intermediate"}:
                    ev["cert_role"] = x["role"]
                ekus = list(x.get("eku") or []) + list((parsed_cert.get("policy") or {}).get("ekus") or [])
                if x.get("code_signing") or "1.3.6.1.5.5.7.3.3" in ekus:
                    ev["signing_kind"] = "code_signing"
                if x.get("key_size"):
                    ev["key_size"] = x["key_size"]
                findings.append(
                    _cloud_finding(
                        host=f"{vname}/{parsed_cert.get('name') or 'cert'}",
                        algorithms=certificate_expiry_algorithms(parsed_cert),
                        evidence=ev,
                        collector="azure.key_vault.certificate",
                        key=f"{v.get('id')}|cert|{parsed_cert.get('name')}",
                    )
                )


def collect_managed_hsms(
    az_cfg: dict[str, Any],
    rgs: list[str] | None,
    findings: list[dict[str, Any]],
    limit: int = 10,
) -> None:
    """Managed HSM pools and their keys (read-only; public key metadata only)."""

    def list_hsms(rg: str | None) -> list[dict[str, Any]]:
        args = ["keyvault", "list", "--resource-type", "hsm"]
        if rg:
            args.extend(["--resource-group", rg])
        data = _az(args)
        return data if isinstance(data, list) else []

    for h in _list_with_rg(list_hsms, rgs)[:limit]:
        hname = h.get("name") or "managed-hsm"
        props = h.get("properties") if isinstance(h.get("properties"), dict) else {}
        findings.append(
            _cloud_finding(
                host=str(hname),
                algorithms=["ManagedHSM", "hsm_inventory"],
                evidence={
                    "resource_id": h.get("id"),
                    "sku": h.get("sku"),
                    "security_domain_activated": props.get("securityDomainProperties"),
                    "public_network_access": props.get("publicNetworkAccess"),
                    "source": "az_keyvault_list_hsm",
                },
                collector="azure.managed_hsm",
                key=str(h.get("id") or hname),
            )
        )
        keys = _az(["keyvault", "key", "list", "--hsm-name", hname]) or []
        if not isinstance(keys, list):
            continue
        for key in keys[:40]:
            kname = key.get("kid", "").split("/")[-1]
            detail = _az(["keyvault", "key", "show", "--hsm-name", hname, "--name", kname]) if kname else None
            merged = dict(key)
            if isinstance(detail, dict):
                merged.update(detail)
                jwk = detail.get("key") or {}
                if isinstance(jwk.get("n"), str):
                    try:
                        merged["key_size"] = len(base64.urlsafe_b64decode(jwk["n"] + "==")) * 8
                    except Exception:  # noqa: BLE001
                        pass
                if jwk.get("kty"):
                    merged.setdefault("kty", jwk.get("kty"))
            parsed = parse_keyvault_key_item(merged)
            parsed["hsm"] = True
            findings.append(
                _cloud_finding(
                    host=f"{hname}/{parsed.get('name') or 'key'}",
                    algorithms=["ManagedHSM", *keyvault_key_algorithms(parsed)[1:]],
                    evidence={"managed_hsm": hname, "key": parsed, "source": "az_managed_hsm_key"},
                    collector="azure.managed_hsm.key",
                    key=f"{h.get('id')}|key|{parsed.get('name')}",
                )
            )


def collect_sql_tde(
    az_cfg: dict[str, Any],
    rgs: list[str] | None,
    findings: list[dict[str, Any]],
    limit: int = 40,
) -> None:
    def list_servers(rg: str | None) -> list[dict[str, Any]]:
        args = ["sql", "server", "list"]
        if rg:
            args.extend(["--resource-group", rg])
        data = _az(args)
        return data if isinstance(data, list) else []

    servers = _list_with_rg(list_servers, rgs)[:20]
    for srv in servers:
        sname = srv.get("name") or "sqlserver"
        rg = srv.get("resourceGroup") or ""
        dbs = _az(["sql", "db", "list", "--resource-group", rg, "--server", sname]) if rg and sname else []
        if not isinstance(dbs, list):
            continue
        for db in dbs[:limit]:
            dbname = db.get("name") or "db"
            if dbname.lower() in {"master"}:
                continue
            tde = _az(
                [
                    "sql",
                    "db",
                    "tde",
                    "show",
                    "--resource-group",
                    rg,
                    "--server",
                    sname,
                    "--database",
                    dbname,
                ]
            )
            parsed = parse_sql_tde(tde if isinstance(tde, dict) else None)
            algs = ["AzureSQL", "TDE_enabled" if parsed.get("tde_enabled") else "TDE_disabled_or_unknown"]
            findings.append(
                _cloud_finding(
                    host=f"{sname}/{dbname}",
                    algorithms=algs,
                    evidence={
                        "server": sname,
                        "database": dbname,
                        "tde": parsed,
                        "source": "az_sql_db_tde_show" if tde else "az_sql_db_list",
                    },
                    collector="azure.sql.tde",
                    key=f"{srv.get('id')}|{dbname}",
                    confidence=CONFIDENCE_CONFIG if tde else CONFIDENCE_ADVISORY,
                )
            )


def collect_vpn_gateways(
    az_cfg: dict[str, Any],
    rgs: list[str] | None,
    findings: list[dict[str, Any]],
    limit: int = 30,
) -> None:
    def list_gw(rg: str | None) -> list[dict[str, Any]]:
        args = ["network", "vnet-gateway", "list"]
        if rg:
            args.extend(["--resource-group", rg])
        data = _az(args)
        return data if isinstance(data, list) else []

    gw_rgs: list[str] = []
    for gw in _list_with_rg(list_gw, rgs)[:limit]:
        parsed = parse_vpn_gateway(gw)
        name = parsed.get("name") or "vnet-gateway"
        m = re.search(r"/resourceGroups/([^/]+)/", str(gw.get("id") or ""), re.I)
        if m and m.group(1) not in gw_rgs:
            gw_rgs.append(m.group(1))
        findings.append(
            _cloud_finding(
                host=str(name),
                algorithms=vpn_gateway_algorithms(parsed),
                evidence={"resource_id": gw.get("id"), "gateway": parsed, "source": "az_network_vnet_gateway"},
                collector="azure.vpn_gateway",
                key=str(gw.get("id") or name),
            )
        )
    collect_vpn_connections(gw_rgs, findings, limit=limit)


def collect_vpn_connections(rgs: list[str], findings: list[dict[str, Any]], limit: int = 30, az=None) -> None:
    az = az or _az
    count = 0
    for rg in rgs:
        data = az(["network", "vpn-connection", "list", "--resource-group", rg])
        for conn in data if isinstance(data, list) else []:
            if count >= limit:
                return
            if not isinstance(conn, dict):
                continue
            count += 1
            parsed = parse_vpn_connection(conn)
            findings.append(
                make_finding(
                    host=str(parsed.get("name") or "vpn-connection"),
                    surface="ike",
                    algorithms=vpn_connection_algorithms(parsed),
                    evidence={"resource_id": conn.get("id"), "connection": parsed,
                              "source": "az_network_vpn_connection"},
                    collector="azure.vpn_connection",
                    key=str(conn.get("id") or parsed.get("name")),
                    confidence=CONFIDENCE_CONFIG,
                    extra=_microsoft_extra(),
                )
            )


def collect_application_gateways(
    az_cfg: dict[str, Any],
    rgs: list[str] | None,
    findings: list[dict[str, Any]],
    limit: int = 30,
) -> None:
    def list_ag(rg: str | None) -> list[dict[str, Any]]:
        args = ["network", "application-gateway", "list"]
        if rg:
            args.extend(["--resource-group", rg])
        data = _az(args)
        return data if isinstance(data, list) else []

    for ag in _list_with_rg(list_ag, rgs)[:limit]:
        name = ag.get("name") or "app-gateway"
        ssl_policy = ag.get("sslPolicy")
        parsed = parse_app_gateway_ssl(ssl_policy if isinstance(ssl_policy, dict) else None)
        findings.append(
            _cloud_finding(
                host=str(name),
                algorithms=app_gateway_algorithms(parsed),
                evidence={
                    "resource_id": ag.get("id"),
                    "ssl_policy": parsed,
                    "sku": ag.get("sku"),
                    "source": "az_network_application_gateway",
                },
                collector="azure.application_gateway",
                key=str(ag.get("id") or name),
            )
        )


def collect_front_door_cdn(
    az_cfg: dict[str, Any],
    rgs: list[str] | None,
    findings: list[dict[str, Any]],
) -> None:
    profiles = _az(["afd", "profile", "list"]) or []
    if isinstance(profiles, list) and profiles:
        for prof in profiles:
            pname = prof.get("name") or "afd-profile"
            prg = prof.get("resourceGroup") or ""
            if rgs and prg and prg not in rgs:
                continue
            domains = (
                _az(["afd", "custom-domain", "list", "--profile-name", pname, "--resource-group", prg])
                if pname and prg
                else []
            )
            if isinstance(domains, list) and domains:
                for dom in domains:
                    parsed = parse_afd_custom_domain(dom)
                    host = parsed.get("host_name") or dom.get("name") or pname
                    findings.append(
                        _cloud_finding(
                            host=str(host),
                            algorithms=afd_domain_algorithms(parsed),
                            evidence={
                                "profile": pname,
                                "domain": parsed,
                                "source": "az_afd_custom_domain",
                            },
                            collector="azure.front_door",
                            key=str(dom.get("id") or f"{pname}|{host}"),
                        )
                    )
            else:
                findings.append(
                    _cloud_finding(
                        host=str(pname),
                        algorithms=["AzureFrontDoor", "profile_inventory"],
                        evidence={"resource": {"id": prof.get("id"), "sku": prof.get("sku")}, "source": "az_afd_profile"},
                        collector="azure.front_door",
                        key=str(prof.get("id") or pname),
                    )
                )
    else:
        classic = _az(["network", "front-door", "list"]) or []
        if isinstance(classic, list) and classic:
            for fd in classic:
                name = fd.get("name") or "front-door"
                findings.append(
                    _cloud_finding(
                        host=str(name),
                        algorithms=["AzureFrontDoor", "classic_front_door"],
                        evidence={"resource_id": fd.get("id"), "source": "az_network_front_door"},
                        collector="azure.front_door",
                        key=str(fd.get("id") or name),
                    )
                )

    cdn_profiles = _az(["cdn", "profile", "list"]) or []
    if isinstance(cdn_profiles, list):
        for prof in cdn_profiles:
            pname = prof.get("name") or ""
            prg = prof.get("resourceGroup") or ""
            if rgs and prg and prg not in rgs:
                continue
            endpoints = (
                _az(["cdn", "endpoint", "list", "--profile-name", pname, "--resource-group", prg])
                if pname and prg
                else []
            )
            if isinstance(endpoints, list):
                for ep in endpoints:
                    parsed = parse_cdn_endpoint_tls(ep)
                    findings.append(
                        _cloud_finding(
                            host=str(parsed.get("name") or ep.get("hostName") or pname),
                            algorithms=["AzureCDN", str(parsed.get("custom_https") or "custom_https_unknown")],
                            evidence={"endpoint": parsed, "profile": pname, "source": "az_cdn_endpoint"},
                            collector="azure.cdn",
                            key=str(ep.get("id") or parsed.get("name")),
                        )
                    )


def _graph_list(resource: str, *, limit: int, select: str) -> list[dict[str, Any]] | None:
    uri = f"https://graph.microsoft.com/v1.0/{resource}?$top={limit}&$select={select}"
    data = _az(["rest", "--method", "GET", "--uri", uri])
    if isinstance(data, dict) and isinstance(data.get("value"), list):
        return data["value"]
    return None


def _entra_app_detail(app: dict[str, Any]) -> dict[str, Any] | None:
    app_id = app.get("appId") or app.get("app_id")
    object_id = app.get("id") or app.get("objectId")
    if app.get("keyCredentials") is not None or app.get("passwordCredentials") is not None:
        return app
    if app_id:
        detail = _az(["ad", "app", "show", "--id", str(app_id)])
        if isinstance(detail, dict):
            return detail
    if object_id:
        detail = _az(["ad", "app", "show", "--id", str(object_id)])
        if isinstance(detail, dict):
            return detail
    return app


def _entra_sp_detail(sp: dict[str, Any]) -> dict[str, Any] | None:
    if sp.get("keyCredentials") is not None or sp.get("passwordCredentials") is not None:
        return sp
    sp_id = sp.get("id")
    if sp_id:
        detail = _az(["ad", "sp", "show", "--id", str(sp_id)])
        if isinstance(detail, dict):
            return detail
    return sp


def _emit_entra_credential_finding(
    findings: list[dict[str, Any]],
    *,
    inventory: dict[str, Any],
    collector: str,
    source: str,
) -> None:
    display = inventory.get("display_name") or inventory.get("app_id") or "entra"
    host = str(display)[:128]
    ev: dict[str, Any] = {
        "credentials": inventory,
        "source": source,
        "note": "Metadata only — no client secret values or private keys exported",
    }
    if entra_is_token_signing(inventory):
        ev["signing_kind"] = "token_signing"
    findings.append(
        _cloud_finding(
            host=host,
            algorithms=entra_credential_algorithms(inventory),
            evidence=ev,
            collector=collector,
            key=f"{inventory.get('entity_type')}|{inventory.get('object_id') or inventory.get('app_id')}",
            confidence=CONFIDENCE_CONFIG,
        )
    )


def collect_entra_apps(findings: list[dict[str, Any]], *, limit: int = 25) -> None:
    apps = _graph_list(
        "applications",
        limit=limit,
        select="id,appId,displayName,keyCredentials,passwordCredentials",
    )
    source = "graph_applications"
    if not apps:
        apps = _az(["ad", "app", "list", "--all", f"--query", f"[0:{limit}]"]) or []
        source = "az_ad_app_list"
    if not isinstance(apps, list) or not apps:
        findings.append(
            _cloud_finding(
                host="entra",
                algorithms=["EntraAppInventory_skipped"],
                evidence={
                    "advisory": True,
                    "note": (
                        "Application inventory unavailable — grant Directory.Read.All or "
                        "Application.Read.All and run az login or SP env credentials"
                    ),
                    "source": source,
                },
                collector="azure.entra.apps",
                key="entra-apps-skip",
                confidence=CONFIDENCE_ADVISORY,
            )
        )
        return

    for app in apps[:limit]:
        detail = _entra_app_detail(app if isinstance(app, dict) else {}) or app
        if not isinstance(detail, dict):
            continue
        fed = None
        if detail.get("id"):
            data = _az([
                "rest", "--method", "GET", "--uri",
                f"https://graph.microsoft.com/v1.0/applications/{detail['id']}/federatedIdentityCredentials",
            ])
            fed = data.get("value") if isinstance(data, dict) else None
        inventory = parse_entra_credential_inventory(detail, entity_type="application", federated=fed)
        _emit_entra_credential_finding(
            findings,
            inventory=inventory,
            collector="azure.entra.apps",
            source=source,
        )


def collect_entra_service_principals(findings: list[dict[str, Any]], *, limit: int = 25) -> None:
    principals = _graph_list(
        "servicePrincipals",
        limit=limit,
        select=(
            "id,appId,displayName,keyCredentials,passwordCredentials,"
            "preferredSingleSignOnMode,preferredTokenSigningKeyThumbprint"
        ),
    )
    source = "graph_service_principals"
    if not principals:
        principals = _az(["ad", "sp", "list", "--all", f"--query", f"[0:{limit}]"]) or []
        source = "az_ad_sp_list"
    if not isinstance(principals, list) or not principals:
        findings.append(
            _cloud_finding(
                host="entra",
                algorithms=["EntraServicePrincipalInventory_skipped"],
                evidence={
                    "advisory": True,
                    "note": (
                        "Service principal inventory unavailable — grant Directory.Read.All and "
                        "re-run with azure.check_entra_apps: true"
                    ),
                    "source": source,
                },
                collector="azure.entra.service_principals",
                key="entra-sp-skip",
                confidence=CONFIDENCE_ADVISORY,
            )
        )
        return

    for sp in principals[:limit]:
        detail = _entra_sp_detail(sp if isinstance(sp, dict) else {}) or sp
        if not isinstance(detail, dict):
            continue
        inventory = parse_entra_credential_inventory(detail, entity_type="service_principal")
        _emit_entra_credential_finding(
            findings,
            inventory=inventory,
            collector="azure.entra.service_principals",
            source=source,
        )


def parse_jwks(jwks: dict[str, Any]) -> list[dict[str, Any]]:
    """Public signing keys from an OIDC JWKS document (kty, size, x5c certificate summary)."""
    out = []
    for k in (jwks or {}).get("keys") or []:
        if not isinstance(k, dict):
            continue
        row: dict[str, Any] = {"kid": k.get("kid"), "kty": k.get("kty"), "use": k.get("use"), "alg": k.get("alg")}
        n = k.get("n")
        if k.get("kty") == "RSA" and isinstance(n, str):
            try:
                raw = base64.urlsafe_b64decode(n + "=" * (-len(n) % 4))
                row["key_size"] = int.from_bytes(raw, "big").bit_length()
            except Exception:  # noqa: BLE001
                pass
        elif k.get("kty") == "EC":
            row["curve"] = k.get("crv")
        x5c = k.get("x5c") or []
        if x5c:
            try:
                desc = certinfo.describe_der(base64.b64decode(x5c[0]))
                row["x509"] = {
                    x: desc.get(x) for x in ("subject", "not_after", "signature_algorithm", "key_size") if desc.get(x)
                }
            except Exception:  # noqa: BLE001
                pass
        out.append(row)
    return out


def jwks_algorithms(keys: list[dict[str, Any]]) -> list[str]:
    algs = ["EntraTokenSigning"]
    for k in keys:
        if k.get("alg"):
            algs.append(str(k["alg"]))
        elif k.get("kty") == "RSA":
            algs.append("RS256")
        if k.get("key_size") and k.get("kty") == "RSA":
            algs.append(f"RSA-{k['key_size']}")
        if k.get("curve"):
            algs.append(_KV_CURVE_TOKENS.get(str(k["curve"]), str(k["curve"])))
        sig = (k.get("x509") or {}).get("signature_algorithm")
        if sig:
            algs.append(str(sig))
    return list(dict.fromkeys(algs))


def _fetch_json(url: str, timeout: int = 10) -> dict[str, Any] | None:
    import urllib.request

    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 — fixed https Microsoft endpoint
            return json.loads(resp.read(1_000_000).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None


def collect_entra_signing_keys(
    findings: list[dict[str, Any]],
    tenant_id: str | None,
    *,
    fetch: Callable[[str], dict[str, Any] | None] | None = None,
) -> None:
    """Tenant token-signing keys (public JWKS) — Microsoft-managed, tracked as a vendor dependency."""
    if not tenant_id:
        acct = _az(["account", "show"])
        tenant_id = acct.get("tenantId") if isinstance(acct, dict) else None
    if not tenant_id or not re.fullmatch(r"[0-9a-fA-F-]{36}|[\w.-]+\.onmicrosoft\.com", str(tenant_id)):
        return
    url = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
    jwks = (fetch or _fetch_json)(url)
    if not isinstance(jwks, dict):
        return
    keys = parse_jwks(jwks)
    if not keys:
        return
    findings.append(
        _cloud_finding(
            host="entra",
            algorithms=jwks_algorithms(keys),
            evidence={
                "signing_kind": "token_signing",
                "vendor_managed": True,
                "key_count": len(keys),
                "keys": keys[:20],
                "source": "oidc_jwks",
                "note": "Microsoft-managed tenant signing keys; migration depends on Entra ID PQ roadmap",
            },
            collector="azure.entra.signing",
            key=f"entra-jwks|{tenant_id}",
            confidence=CONFIDENCE_CONFIG,
        )
    )


def optional_pq_advisory(findings: list[dict[str, Any]]) -> None:
    findings.append(
        _cloud_finding(
            host="azure",
            algorithms=["PQ_readiness_advisory"],
            evidence={
                "advisory": True,
                "low_confidence": True,
                "note": (
                    "Low-confidence advisory only: Entra app/SP and Azure edge TLS inventories here do "
                    "not assert ML-KEM or hybrid PQ on Microsoft identity paths. Cross-check Microsoft "
                    "quantum-safe product guidance separately; do not infer ML-KEM from this scan."
                ),
            },
            collector="azure.pq_advisory",
            key="pq-advisory",
            confidence=CONFIDENCE_ADVISORY,
        )
    )


# Algorithm tokens deliberately avoid the letters MLKEM so scoring does not treat a gap as PQ-ready.
_QSP_SPECS: tuple[dict[str, Any], ...] = (
    {
        "id": "entra_login_mlkem",
        "needles": ("entra", "ml-kem"),
        "algorithm": "qsp_entra_login_gap",
        "key": "entra-qsp-login-mlkem",
        "host": "qsp:entra-login",
        "next_action": (
            "Track Microsoft QSP until Entra login offers a hybrid ML-KEM group, then re-probe with OpenSSL 3.5+."
        ),
    },
    {
        "id": "key_vault_pq_key_types",
        "needles": ("key vault", "ml-kem"),
        "algorithm": "qsp_key_vault_gap",
        "key": "entra-qsp-kv-pq-keys",
        "host": "qsp:key-vault",
        "next_action": (
            "Track Microsoft QSP until Key Vault and Managed HSM expose ML-KEM and ML-DSA key types."
        ),
    },
)
_PQ_KEY_MARKERS = ("ml-kem", "mlkem", "ml-dsa", "mldsa", "kyber", "dilithium")


def load_microsoft_roadmap(path: Path | None = None) -> dict[str, Any]:
    """Microsoft block of ``vendor_roadmaps.yaml`` (empty dict if the file cannot be read)."""
    import yaml

    rules = Path(path) if path else (_ROOT / "rules" / "vendor_roadmaps.yaml")
    try:
        data = yaml.safe_load(rules.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    block = data.get("microsoft") if isinstance(data, dict) else None
    return block if isinstance(block, dict) else {}


def qsp_gap_text(roadmap: dict[str, Any], spec: dict[str, Any]) -> str:
    gaps = [str(item) for item in roadmap.get("gaps") or []]
    needles = tuple(str(n).lower() for n in spec["needles"])
    for gap in gaps:
        low = gap.lower()
        if all(needle in low for needle in needles):
            return gap
    return str(spec["next_action"])


def pq_key_types_observed(findings: list[dict[str, Any]]) -> bool:
    """True when a Key Vault or Managed HSM key already uses an ML-KEM / ML-DSA type."""
    for finding in findings:
        if finding.get("collector") not in {"azure.key_vault.key", "azure.managed_hsm.key"}:
            continue
        key = (finding.get("evidence") or {}).get("key") or {}
        blob = " ".join(
            str(part)
            for part in (
                *(finding.get("algorithms") or []),
                key.get("kty") if isinstance(key, dict) else "",
                key.get("crv") if isinstance(key, dict) else "",
            )
        ).lower()
        if any(marker in blob for marker in _PQ_KEY_MARKERS):
            return True
    return False


def entra_qsp_roadmap_gaps(
    findings: list[dict[str, Any]],
    *,
    tenant_id: str | None = None,
    roadmap: dict[str, Any] | None = None,
    hybrid: dict[str, Any] | None = None,
) -> None:
    """Standalone QSP roadmap-gap findings when Azure collection is enabled.

    Open gaps set ``evidence.roadmap_gap`` to a stable id so POA&M records them as
    ``vendor_dependency``. A gap that the probe or key inventory has already observed
    stays in the run (so a prior item can close) but is not an open roadmap gap.
    """
    ms = roadmap if roadmap is not None else load_microsoft_roadmap()
    hybrid = hybrid or {}
    login_observed = bool(hybrid.get("selected"))
    vault_observed = pq_key_types_observed(findings)
    tid = tenant_id or "common"
    for spec in _QSP_SPECS:
        observed = login_observed if spec["id"] == "entra_login_mlkem" else vault_observed
        gap_text = qsp_gap_text(ms, spec)
        evidence: dict[str, Any] = {
            "vendor_managed": True,
            "qsp": True,
            "gap_id": spec["id"],
            "gap": gap_text,
            "tenant_id": tid,
            "note": gap_text,
            "source": "vendor_roadmaps.yaml",
            "commitment": ms.get("commitment"),
            "next_action": spec["next_action"],
            "observed": observed,
        }
        if spec["id"] == "entra_login_mlkem" and hybrid:
            evidence["hybrid_mlkem"] = {
                key: hybrid.get(key)
                for key in ("offered", "selected", "negotiated_group", "openssl_version", "reason", "group")
            }
        if not observed:
            evidence["roadmap_gap"] = spec["id"]
        findings.append(
            _cloud_finding(
                host=spec["host"],
                algorithms=["qsp_gap", spec["algorithm"]],
                evidence=evidence,
                collector="azure.entra.qsp",
                key=f"{spec['key']}|{tid}",
                confidence=CONFIDENCE_CONFIG,
            )
        )


def probe_entra_login_mlkem(
    findings: list[dict[str, Any]],
    *,
    tenant_id: str = "common",
    hybrid: dict[str, Any] | None = None,
    **offer_kw: Any,
) -> dict[str, Any]:
    """Offer the hybrid ML-KEM group to the Entra login endpoint when OpenSSL is 3.5+.

    ``hybrid`` or ``offer_kw`` (``version_text``, ``s_client_text``, ``runner``) keep tests
    off the network. The standalone QSP finding owns the POA&M roadmap gap; this finding
    only records what the client offered and what the server selected.
    """
    host = "login.microsoftonline.com"
    if hybrid is None:
        sys.path.insert(0, str(_ROOT / "collectors" / "network"))
        from tls_ssh_probe import offer_hybrid_mlkem_group  # type: ignore

        hybrid = offer_hybrid_mlkem_group(host, 443, sni=host, **offer_kw)
    selected = bool(hybrid.get("selected"))
    offered = bool(hybrid.get("offered"))
    negotiated = hybrid.get("negotiated_group")
    if hybrid.get("reason") == "handshake_error":
        algorithms = ["Entra_login_TLS_probe_error"]
        confidence = CONFIDENCE_ADVISORY
        note = "Hybrid ML-KEM offer failed before a group was negotiated."
    elif selected and negotiated:
        algorithms = ["Entra_login_TLS", str(negotiated)]
        confidence = CONFIDENCE_CONFIG
        note = "Entra login selected the offered hybrid ML-KEM group."
    elif offered:
        algorithms = ["Entra_login_TLS", "classical_kex_only"]
        confidence = CONFIDENCE_CONFIG
        note = "Offered the hybrid ML-KEM group; Entra login did not select it."
    else:
        algorithms = ["Entra_login_TLS", "hybrid_group_not_offered"]
        confidence = CONFIDENCE_CONFIG
        note = "Local OpenSSL cannot offer the hybrid ML-KEM group (need OpenSSL 3.5+)."
    evidence: dict[str, Any] = {
        "probe": "openssl_s_client",
        "group_offered": hybrid.get("group"),
        "offered": offered,
        "selected": selected,
        "negotiated_group": negotiated,
        "openssl_version": hybrid.get("openssl_version"),
        "reason": hybrid.get("reason"),
        "tenant_id": tenant_id,
        "note": note,
        "vendor_managed": True,
    }
    if hybrid.get("error") and hybrid.get("reason") == "handshake_error":
        evidence["error"] = hybrid["error"]
    findings.append(
        _cloud_finding(
            host=host,
            algorithms=algorithms,
            evidence=evidence,
            collector="azure.entra.mlkem_probe",
            key=f"entra-mlkem-probe|{tenant_id}",
            confidence=confidence,
        )
    )
    return hybrid


def _try_sdk_enrichment(sub: str | None, findings: list[dict[str, Any]]) -> None:
    """Best-effort SDK pass; findings already come from az CLI."""
    if not sub:
        return
    try:
        from azure.identity import DefaultAzureCredential  # noqa: F401
        from azure.mgmt.resource import ResourceManagementClient  # noqa: F401
    except ImportError:
        return
    try:
        from azure.identity import DefaultAzureCredential
        from azure.mgmt.resource import ResourceManagementClient

        cred = DefaultAzureCredential(exclude_interactive_browser_credential=False)
        ResourceManagementClient(cred, sub).resource_groups.list()
        findings.append(
            _cloud_finding(
                host="azure",
                algorithms=["AzureSDK", "authenticated"],
                evidence={"subscription_id": sub, "source": "azure_mgmt_resource"},
                collector="azure.sdk",
                key="sdk-auth",
                confidence=CONFIDENCE_CONFIG,
            )
        )
    except Exception as exc:
        findings.append(
            _cloud_finding(
                host="azure",
                algorithms=["AzureSDK", "auth_failed"],
                evidence={"error": str(exc)[:240], "source": "azure_mgmt_resource"},
                collector="azure.sdk",
                key="sdk-auth-fail",
                confidence=CONFIDENCE_ADVISORY,
            )
        )


def collect(profile: dict[str, Any]) -> list[dict[str, Any]]:
    az_cfg = profile.get("azure") or {}
    if not az_cfg.get("enabled"):
        return [
            make_finding(
                host="azure",
                surface="cloud",
                algorithms=["azure_disabled"],
                evidence={"note": "Set azure.enabled: true and run az login or set AZURE_CLIENT_ID/SECRET/TENANT_ID"},
                collector="azure",
                key="disabled",
                confidence=CONFIDENCE_ADVISORY,
            )
        ]

    findings: list[dict[str, Any]] = []
    rgs = _resource_groups(az_cfg)
    sub = _subscription_id(az_cfg)
    _ensure_subscription(sub)

    findings.append(
        _cloud_finding(
            host="azure",
            algorithms=["AzureSubscription"],
            evidence={
                "subscription_id": sub,
                "tenant_id": az_cfg.get("tenant_id") or None,
                "resource_groups": rgs,
                **_auth_context(az_cfg),
            },
            collector="azure.context",
            key="context",
        )
    )

    if az_cfg.get("check_app_service", True):
        collect_app_services(az_cfg, rgs, findings)
    if az_cfg.get("check_storage", True):
        collect_storage(az_cfg, rgs, findings)
    if az_cfg.get("check_key_vault", True):
        collect_key_vaults(az_cfg, rgs, findings)
    if az_cfg.get("check_managed_hsm", True):
        collect_managed_hsms(az_cfg, rgs, findings)
    if az_cfg.get("check_sql", True):
        collect_sql_tde(az_cfg, rgs, findings)
    if az_cfg.get("check_vpn_gateway", True):
        collect_vpn_gateways(az_cfg, rgs, findings)
    if az_cfg.get("check_application_gateway", True):
        collect_application_gateways(az_cfg, rgs, findings)
    if az_cfg.get("check_front_door", True):
        collect_front_door_cdn(az_cfg, rgs, findings)
    if az_cfg.get("check_entra_apps", False):
        entra_limit = int(az_cfg.get("entra_inventory_limit") or 25)
        collect_entra_apps(findings, limit=entra_limit)
        if az_cfg.get("check_entra_service_principals", True):
            collect_entra_service_principals(findings, limit=entra_limit)
    if az_cfg.get("check_entra_endpoint", True):
        findings.append(probe_entra_endpoint())
    if az_cfg.get("check_entra_signing", False):
        collect_entra_signing_keys(findings, az_cfg.get("tenant_id"))
    if az_cfg.get("pq_advisory", False):
        optional_pq_advisory(findings)
    hybrid: dict[str, Any] | None = None
    if az_cfg.get("probe_entra_mlkem", True):
        hybrid = probe_entra_login_mlkem(
            findings, tenant_id=str(az_cfg.get("tenant_id") or "common")
        )
    if az_cfg.get("check_entra_qsp_gaps", True):
        entra_qsp_roadmap_gaps(findings, tenant_id=az_cfg.get("tenant_id"), hybrid=hybrid)

    _try_sdk_enrichment(sub, findings)

    if not any(f.get("collector") != "azure.context" for f in findings):
        findings.append(
            _cloud_finding(
                host="azure",
                algorithms=["azure_no_inventory"],
                evidence={
                    "hint": "Install Azure CLI, az login, and grant Reader on subscription",
                    "az_on_path": bool(shutil.which("az")),
                },
                collector="azure",
                key="empty",
                confidence=CONFIDENCE_ADVISORY,
            )
        )
    return findings


def main() -> int:
    import yaml

    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("-o", "--output", required=True)
    args = ap.parse_args()
    profile = yaml.safe_load(Path(args.profile).read_text(encoding="utf-8")) or {}
    findings = collect(profile)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(dumps_jsonl(findings), encoding="utf-8")
    print(f"Wrote {len(findings)} Azure findings to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())