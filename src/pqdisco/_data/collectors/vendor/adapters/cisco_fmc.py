"""Cisco Secure Firewall Management Center (FMC) REST API — read-only.

Session: ``POST /api/fmc_platform/v1/auth/generatetoken`` (HTTP Basic) returns ``X-auth-access-token``
and ``DOMAIN_UUID`` headers; ``POST /api/fmc_platform/v1/auth/revokeaccess`` ends it (always attempted).
Reads: server version, device records (FTD fleet), IKEv2 policies and IKEv2 IPsec proposals.
"""

from __future__ import annotations

import base64
import re
import urllib.parse
from typing import Any

from .ike import ike_tokens
from .transport import Request, api_host, api_path, api_port, auth_request, env, failure, header, json_body, tls_mode

TOKEN_PATH = "/api/fmc_platform/v1/auth/generatetoken"
REVOKE_PATH = "/api/fmc_platform/v1/auth/revokeaccess"
SERVER_VERSION_PATH = "/api/fmc_platform/v1/info/serverversion"
CONFIG = "/api/fmc_config/v1/domain/{domain}"
PAGE_LIMIT = 1000
MAX_PAGES = 10
_UUID = re.compile(r"^[0-9a-fA-F-]{36}$")
_VERSION = re.compile(r"(\d+(?:\.\d+)+)")


def _items(body: Any) -> list[dict[str, Any]]:
    items = body.get("items") if isinstance(body, dict) else None
    return [i for i in items or [] if isinstance(i, dict)]


def _system_defined(obj: dict[str, Any]) -> bool:
    ro = (obj.get("metadata") or {}).get("readOnly") or {}
    return ro.get("state") is True


def _paged(get, path: str) -> tuple[list[dict[str, Any]], str | None]:
    items: list[dict[str, Any]] = []
    for _ in range(MAX_PAGES):
        sep = "&" if "?" in path else "?"
        res = get(f"{path}{sep}offset={len(items)}&limit={PAGE_LIMIT}")
        body = json_body(res)
        if not res.get("ok") or not isinstance(body, dict):
            return items, failure(res, path.split("?", 1)[0].rsplit("/", 1)[-1])
        batch = _items(body)
        items.extend(batch)
        count = int((body.get("paging") or {}).get("count") or len(items))
        if not batch or len(items) >= count:
            break
    return items, None


def _device(rec: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": str(rec.get("name") or ""),
        "host": str(rec.get("hostName") or ""),
        "product": "ftd",
        "model": str(rec.get("model") or ""),
        "version": str(rec.get("sw_version") or ""),
        "mode": rec.get("ftdMode"),
    }


def _ike_summary(policies: list[dict[str, Any]], proposals: list[dict[str, Any]]) -> tuple[dict[str, Any], list[str]]:
    custom_pol = [p for p in policies if not _system_defined(p)]
    custom_prop = [p for p in proposals if not _system_defined(p)]
    pol_rows = [
        {
            "name": p.get("name"),
            "encryption": p.get("encryptionAlgorithms") or [],
            "integrity": p.get("integrityAlgorithms") or [],
            "prf": p.get("prfIntegrityAlgorithms") or [],
            "dh_groups": p.get("diffieHellmanGroups") or [],
        }
        for p in custom_pol
    ]
    prop_rows = [
        {"name": p.get("name"), "encryption": p.get("encryptionAlgorithms") or [],
         "integrity": p.get("integrityAlgorithms") or []}
        for p in custom_prop
    ]
    tokens = ike_tokens(
        [r["encryption"] for r in pol_rows], [r["integrity"] for r in pol_rows], [r["prf"] for r in pol_rows],
        [r["dh_groups"] for r in pol_rows], [r["encryption"] for r in prop_rows], [r["integrity"] for r in prop_rows],
    )
    if pol_rows:
        tokens.insert(0, "IKEv2")
    summary = {
        "scope": "configured FMC objects (not per-device assignment); system-defined defaults skipped",
        "ikev2_policies": pol_rows[:25],
        "ikev2_ipsec_proposals": prop_rows[:25],
        "system_defined_skipped": (len(policies) - len(custom_pol)) + (len(proposals) - len(custom_prop)),
    }
    return summary, tokens


def _match_device(entry: dict[str, Any], devices: list[dict[str, Any]]) -> dict[str, Any] | None:
    host = str(entry.get("host") or "").lower()
    name = str(entry.get("device") or "").lower()
    for d in devices:
        if host and d["host"].lower() == host or name and d["name"].lower() == name:
            return d
    return None


def fmc_status(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    request = request or auth_request
    user = str(entry.get("username") or "")
    password = env(entry.get("credential_env"))
    if not user or not password:
        return {"error": "username / credential_env not set"}
    port = api_port(entry, 443)
    out: dict[str, Any] = {"endpoint": "FMC REST (fmc_platform / fmc_config v1)", "tls": tls_mode(entry) or "refused"}
    basic = base64.b64encode(f"{user}:{password}".encode()).decode()
    res = request(entry, "POST", port, api_path(entry, TOKEN_PATH), {"Authorization": f"Basic {basic}"}, b"")
    token = header(res, "X-auth-access-token")
    if not token:
        out["error"] = failure(res, "generatetoken")
        return out
    out["session"] = {"revoked": False}
    hdrs = {"X-auth-access-token": token, "Accept": "application/json"}

    def get(path: str) -> dict[str, Any]:
        return request(entry, "GET", port, api_path(entry, path), hdrs)

    try:
        sv = _items(json_body(get(SERVER_VERSION_PATH)))
        raw_ver = str((sv[0] if sv else {}).get("serverVersion") or "")
        m = _VERSION.search(raw_ver)
        if m:
            out["manager_version"] = m.group(1)
            build = re.search(r"build\s+(\d+)", raw_ver, re.I)
            if build:
                out["build"] = build.group(1)
        domain = header(res, "DOMAIN_UUID")
        if not _UUID.match(domain):
            out["error"] = "no DOMAIN_UUID in token response"
            return out
        base = CONFIG.format(domain=urllib.parse.quote(domain))
        records, err = _paged(get, f"{base}/devices/devicerecords?expanded=true")
        devices = [_device(r) for r in records]
        out["devices"] = devices
        if err:
            out["devices_error"] = err
        policies, perr = _paged(get, f"{base}/object/ikev2policies?expanded=true")
        proposals, prerr = _paged(get, f"{base}/object/ikev2ipsecproposals?expanded=true")
        if perr or prerr:
            out["ike_error"] = perr or prerr
        out["ike"], out["algorithms"] = _ike_summary(policies, proposals)

        target = _match_device(entry, devices)
        is_manager = str(entry.get("product") or "").lower() == "fmc" or (
            str(entry.get("host") or "").lower() == api_host(entry).lower())
        if target and target["version"]:
            out["version"], out["model"] = target["version"], target["model"]
        elif is_manager and out.get("manager_version"):
            out["version"], out["model"] = out["manager_version"], "FMC"
        elif not out.get("manager_version"):
            out["error"] = "no server version in response"
        return out
    finally:
        rv = request(entry, "POST", port, api_path(entry, REVOKE_PATH), {"X-auth-access-token": token}, b"")
        out["session"]["revoked"] = bool(rv.get("ok"))
