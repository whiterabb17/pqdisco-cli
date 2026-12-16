"""Sophos Firewall (SFOS) XML API: Login-only request; firmware train from the APIVersion attribute."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from .transport import Request, api_path, api_port, auth_request, env, tls_mode

CONTROLLER_PATH = "/webconsole/APIController"


def sfos_api_version(api_version: str) -> str | None:
    """SFOS XML ``APIVersion`` (e.g. 2105.1) -> firmware train (21.5)."""
    m = re.fullmatch(r"(\d{2})(\d{2})\.\d+", api_version or "")
    return f"{int(m.group(1))}.{int(m.group(2))}" if m else None


def sfos_status(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    request = request or auth_request
    password = env(entry.get("credential_env"))
    user = str(entry.get("username") or "")
    if not password or not user:
        return {"error": "username / credential_env not set"}
    reqxml = (f"<Request><Login><Username>{xml_escape(user)}</Username>"
              f"<Password>{xml_escape(password)}</Password></Login></Request>")
    res = request(entry, "POST", api_port(entry, 4444), api_path(entry, CONTROLLER_PATH),
                  {"Content-Type": "application/x-www-form-urlencoded"},
                  urllib.parse.urlencode({"reqxml": reqxml}).encode())
    out: dict[str, Any] = {"endpoint": f"{CONTROLLER_PATH} (Login)", "status": res.get("status"),
                           "tls": tls_mode(entry) or "refused"}
    body = res.get("body_snippet") or ""
    m = re.search(r'APIVersion="([^"]+)"', body)
    if m:
        out["api_version"] = m.group(1)
        ver = sfos_api_version(m.group(1))
        if ver:
            out["version"] = ver
    status = re.search(r"<status[^>]*>([^<]*)</status>", body, re.I)
    if status:
        out["login_status"] = status.group(1).strip()[:80]
    if "version" not in out:
        out["error"] = res.get("error") or "no APIVersion in response"
    return out


def _sfos_get(entry: dict[str, Any], entity_xml: str, request: Request) -> dict[str, Any]:
    """Authenticated XML Get for one entity; never returns password material."""
    password = env(entry.get("credential_env"))
    user = str(entry.get("username") or "")
    if not password or not user:
        return {"error": "username / credential_env not set"}
    reqxml = (
        f"<Request><Login><Username>{xml_escape(user)}</Username>"
        f"<Password>{xml_escape(password)}</Password></Login>"
        f"<Get>{entity_xml}</Get></Request>"
    )
    res = request(
        entry,
        "POST",
        api_port(entry, 4444),
        api_path(entry, CONTROLLER_PATH),
        {"Content-Type": "application/x-www-form-urlencoded"},
        urllib.parse.urlencode({"reqxml": reqxml}).encode(),
    )
    body = res.get("body_snippet") or ""
    # Strip any accidental password / PSK echoes from snippets.
    body = re.sub(r"(?i)<Password>[^<]*</Password>", "<Password>***</Password>", body)
    body = re.sub(
        r"(?i)<PresharedKey>[^<]*</PresharedKey>",
        "<PresharedKey>***</PresharedKey>",
        body,
    )
    body = re.sub(
        r"(?i)<(SharedKey|PreSharedKey|PSK)>[^<]*</\1>",
        r"<\1>***</\1>",
        body,
    )
    return {
        "endpoint": f"{CONTROLLER_PATH} Get",
        "status": res.get("status"),
        "tls": tls_mode(entry) or "refused",
        "body_snippet": body[:4000],
        "ok": bool(res.get("ok")),
        "error": res.get("error"),
    }


def sfos_ipsec_profiles(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    """XML Get for IPsec connection/policy entities (published SFOS API names; unverified live)."""
    request = request or auth_request
    # Always fetch both: connection names + policy crypto fields.
    primary = _sfos_get(entry, "<IPSecConnection/>", request)
    primary["fallback"] = _sfos_get(entry, "<VPNPolicy/>", request)
    primary["has_psk_fields_redacted"] = True
    primary["live_verified"] = False
    return primary


def sfos_admin_tls(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    """XML Get for admin / webadmin TLS settings."""
    request = request or auth_request
    out = _sfos_get(entry, "<AdminSettings/>", request)
    if out.get("error") or not out.get("ok"):
        out["fallback"] = _sfos_get(entry, "<WebAdminSettings/>", request)
    out["live_verified"] = False
    return out


def sfos_depth(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    """Combined depth read; top-level keys match ``sfos_status`` for fingerprinting."""
    request = request or auth_request
    status = sfos_status(entry, request)
    from .ike import ike_tokens

    ipsec = sfos_ipsec_profiles(entry, request)
    admin = sfos_admin_tls(entry, request)
    algs: list[str] = []
    blobs = [
        ipsec.get("body_snippet"),
        admin.get("body_snippet"),
        (ipsec.get("fallback") or {}).get("body_snippet") if isinstance(ipsec.get("fallback"), dict) else None,
        (admin.get("fallback") or {}).get("body_snippet") if isinstance(admin.get("fallback"), dict) else None,
    ]
    for blob in blobs:
        text = str(blob or "")
        if not text:
            continue
        algs.extend(ike_tokens(text))
        low = text.lower()
        if "3des" in low:
            algs.append("3DES")
        # Sophos: 14(DH2048) / 5(DH1536) / 1(DH768)
        for m in re.finditer(r"\b(\d{1,2})\s*\(\s*dh(\d{3,4})\s*\)", low):
            algs.extend(ike_tokens(m.group(1), f"dh{m.group(2)}"))
        for m in re.finditer(r"\b(\d{1,2})\s*\(\s*(ecp\d+|curve25519)\s*\)", low):
            algs.extend(ike_tokens(m.group(1), m.group(2)))
            if m.group(2) in {"ecp192", "ecp224"}:
                algs.append("P-192" if "192" in m.group(2) else "P-224")
        if re.search(r"tlsv?1(?:\.0)?(?!\.[1-9])", low) or re.search(r"tls\s+1(?:\.0)?(?!\.[1-9])", low):
            algs.append("TLSv1.0")
        if "tlsv1.1" in low or "tls 1.1" in low:
            algs.append("TLSv1.1")
        if "md5" in low:
            algs.append("HMAC-MD5")
        if re.search(r"sha[-_]?1(?![0-9])", low):
            algs.append("HMAC-SHA1-96")
    out = {
        **status,
        "ipsec": ipsec,
        "admin_tls": admin,
        "live_verified": False,
    }
    if algs:
        out["algorithms"] = sorted(set(algs))
    return out
