"""Acronis Cyber Protect Cloud API — read-only (management-server / on-prem consoles are out of scope).

Session: ``POST /api/2/idp/token`` (OAuth2 client credentials, HTTP Basic client auth) returns a bearer
``access_token``; ``POST /api/2/idp/revoke_token`` revokes it (always attempted).
Reads: ``GET /api/agent_manager/v2/agents`` (protected machines) and
``GET /api/policy_management/v4/policies?include_settings=true`` (protection-plan backup encryption);
both cursor-paged via ``paging.cursors.after``.
Profile: ``api_base_url`` = datacenter URL, ``username`` = API client id, ``credential_env`` = client secret.
"""

from __future__ import annotations

import base64
import urllib.parse
from typing import Any

from .transport import Request, api_path, api_port, auth_request, env, failure, json_body, tls_mode

TOKEN_PATH = "/api/2/idp/token"
REVOKE_PATH = "/api/2/idp/revoke_token"
AGENTS_PATH = "/api/agent_manager/v2/agents"
POLICIES_PATH = "/api/policy_management/v4/policies"
POLICIES_QUERY = "include_settings=true&include_settings_constraints=false"
MAX_PAGES = 10
_FORM = {"Content-Type": "application/x-www-form-urlencoded"}
_LEVEL_RANK = {"none": 0, "aes128": 1, "aes192": 2, "aes256": 3}


def _items(body: Any) -> list[dict[str, Any]]:
    items = body.get("items") if isinstance(body, dict) else None
    return [i for i in items or [] if isinstance(i, dict)]


def _after(body: Any) -> str:
    cursors = ((body or {}).get("paging") or {}).get("cursors") or {} if isinstance(body, dict) else {}
    return str(cursors.get("after") or "")


def _agent(a: dict[str, Any]) -> dict[str, Any]:
    ver = a.get("version")
    if isinstance(ver, dict):
        ver = (ver.get("current") or {}).get("release_id") or ver.get("release_id")
    platform = a.get("platform") or a.get("os") or {}
    host = str(a.get("hostname") or a.get("name") or "")
    return {
        "name": host,
        "host": host,
        "product": "cyber_protect_agent",
        "model": str(platform.get("name") or platform.get("family") or "") if isinstance(platform, dict) else "",
        "version": str(ver or ""),
        "online": a.get("online"),
    }


def encryption_level(setting: Any) -> str | None:
    """aes256 / aes192 / aes128 / none from a plan's encryption setting; None when not determinable."""
    if isinstance(setting, dict):
        if setting.get("enabled") is False:
            return "none"
        raw = setting.get("algorithm") or setting.get("type") or setting.get("mode")
    else:
        raw = setting
    if raw is None or isinstance(raw, (dict, list, tuple, set)):
        return None
    s = str(raw).lower().replace("-", "").replace("_", "")
    if s in {"none", "off", "disabled", "false", "no"}:
        return "none"
    for bits in ("256", "192", "128"):
        if bits in s:
            return f"aes{bits}"
    return None


def _walk_encryption(node: Any) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k.lower() == "encryption":
                level = encryption_level(v)
                if level:
                    found.append(level)
            else:
                found.extend(_walk_encryption(v))
    elif isinstance(node, list):
        for v in node:
            found.extend(_walk_encryption(v))
    return found


def _plan(item: dict[str, Any]) -> dict[str, Any]:
    parts = item.get("policy") if isinstance(item.get("policy"), list) else [item]
    name = ""
    for p in parts:
        if isinstance(p, dict) and str(p.get("type") or "").startswith("policy.protection") and p.get("name"):
            name = str(p["name"])
            break
    name = name or str(item.get("name") or (parts[0].get("name") if parts and isinstance(parts[0], dict) else ""))
    levels = _walk_encryption(parts)
    worst = min(levels, key=_LEVEL_RANK.__getitem__) if levels else None
    return {"name": name, "encryption": worst or "not_reported"}


def acronis_status(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    request = request or auth_request
    client_id = str(entry.get("username") or "")
    secret = env(entry.get("credential_env"))
    if not client_id or not secret:
        return {"error": "username (client id) / credential_env (client secret) not set"}
    if not entry.get("api_base_url"):
        return {"error": "api_base_url (Acronis datacenter URL) not set"}
    port = api_port(entry, 443)
    client_auth = {"Authorization": "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()}
    out: dict[str, Any] = {"endpoint": "Acronis Cyber Protect Cloud API", "tls": tls_mode(entry) or "refused"}
    res = request(entry, "POST", port, api_path(entry, TOKEN_PATH), {**client_auth, **_FORM},
                  urllib.parse.urlencode({"grant_type": "client_credentials"}).encode())
    body = json_body(res)
    token = str(body.get("access_token") or "") if res.get("ok") and isinstance(body, dict) else ""
    if not token:
        out["error"] = failure(res, "idp/token")
        return out
    out["session"] = {"revoked": False}
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    def paged(path: str, query: str, label: str) -> tuple[list[dict[str, Any]], str | None, bool]:
        items: list[dict[str, Any]] = []
        url = f"{path}?{query}" if query else path
        for _ in range(MAX_PAGES):
            res = request(entry, "GET", port, api_path(entry, url), hdrs)
            body = json_body(res)
            if not res.get("ok") or not isinstance(body, dict):
                return items, failure(res, label), False
            items.extend(_items(body))
            after = _after(body)
            if not after:
                return items, None, False
            url = f"{path}?{query + '&' if query else ''}after={urllib.parse.quote(after, safe='')}"
        return items, None, True

    try:
        agents, err, truncated = paged(AGENTS_PATH, "", "agents")
        out["devices"] = [_agent(a) for a in agents if a.get("hostname") or a.get("name")]
        if err:
            out["devices_error"] = err
        if truncated:
            out["devices_truncated"] = True

        items, err, truncated = paged(POLICIES_PATH, POLICIES_QUERY, "policies")
        if err and not items:
            out["plans_error"] = err
            return out
        plans = [_plan(i) for i in items]
        out["plans"] = plans[:50]
        levels = sorted({p["encryption"] for p in plans if p["encryption"] in _LEVEL_RANK},
                        key=_LEVEL_RANK.__getitem__)
        out["algorithms"] = [f"acronis_encryption_{lv}" for lv in levels]
        out["plans_unencrypted"] = sum(1 for p in plans if p["encryption"] == "none")
        if err:
            out["plans_error"] = err
        if truncated:
            out["plans_truncated"] = True
        return out
    finally:
        rv = request(entry, "POST", port, api_path(entry, REVOKE_PATH), {**client_auth, **_FORM},
                     urllib.parse.urlencode({"token": token}).encode())
        out["session"]["revoked"] = bool(rv.get("ok"))
