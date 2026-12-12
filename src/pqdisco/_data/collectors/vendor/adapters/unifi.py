"""UniFi Network Integration API (Network 9.x+) — read-only, ``X-API-KEY`` header (stateless, nothing to revoke).

Reads under ``{prefix}/v1``: ``info`` (Network application version), ``sites`` and
``sites/{id}/devices`` (offset/limit paged), plus ``sites/{id}/devices/{deviceId}`` for firmware.
``prefix`` defaults to ``/proxy/network/integration`` (UniFi OS consoles); a self-hosted Network
server sets it via the ``api_base_url`` path. When ``info`` is absent (pre-9.x Network), falls back to the
legacy ``status`` read (``meta.server_version``) without sending the key.
Profile: ``api_token_env`` / ``credential_env`` (default ``UNIFI_API_KEY``).
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

from .transport import Request, api_host, api_path, api_port, auth_request, env, failure, json_body, tls_mode

DEFAULT_PREFIX = "/proxy/network/integration"
LEGACY_STATUS_PATHS = ("/proxy/network/status", "/status")
PAGE_LIMIT = 200
MAX_PAGES = 10
MAX_SITES = 200
DETAIL_LIMIT = 200


def _prefix(entry: dict[str, Any]) -> str:
    return api_path(entry, "") or DEFAULT_PREFIX


def _key(entry: dict[str, Any]) -> str | None:
    named = entry.get("api_token_env") or entry.get("credential_env")
    return env(named) if named else env("UNIFI_API_KEY")


def legacy_status_version(body: Any) -> str:
    """``server_version`` from a legacy Network ``/status`` body (``{"meta": {...}}``), else ''."""
    if not isinstance(body, dict):
        return ""
    meta = body.get("meta") if isinstance(body.get("meta"), dict) else body
    return str(meta.get("server_version") or meta.get("version") or "")


def _data(body: Any) -> list[dict[str, Any]]:
    items = body.get("data") if isinstance(body, dict) else None
    return [i for i in items or [] if isinstance(i, dict)]


def unifi_status(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    request = request or auth_request
    key = _key(entry)
    if not key:
        return {"error": "api_token_env / credential_env (UniFi API key) not set"}
    port = api_port(entry, int(entry.get("port") or 443))
    prefix = _prefix(entry)
    hdrs = {"X-API-KEY": key, "Accept": "application/json"}
    out: dict[str, Any] = {"endpoint": "UniFi Network Integration API", "tls": tls_mode(entry) or "refused",
                           "session": {"stateless": True}}

    def get(path: str) -> dict[str, Any]:
        return request(entry, "GET", port, f"{prefix}/v1{path}", hdrs)

    res = get("/info")
    info = json_body(res)
    if res.get("status") == 404 or (res.get("ok") and not isinstance(info, dict)):
        return _legacy(entry, request, port, out)
    if not res.get("ok") or not isinstance(info, dict):
        out["error"] = failure(res, "info")
        return out
    if info.get("applicationVersion"):
        out["manager_version"] = str(info["applicationVersion"])

    def paged(path: str, label: str, pages: int = MAX_PAGES) -> tuple[list[dict[str, Any]], str | None, bool]:
        items: list[dict[str, Any]] = []
        for page in range(pages):
            res = get(f"{path}?offset={page * PAGE_LIMIT}&limit={PAGE_LIMIT}")
            body = json_body(res)
            if not res.get("ok") or not isinstance(body, dict):
                return items, failure(res, label), False
            batch = _data(body)
            items.extend(batch)
            total = body.get("totalCount")
            if len(batch) < PAGE_LIMIT or (isinstance(total, int) and (page + 1) * PAGE_LIMIT >= total):
                return items, None, False
        return items, None, True

    sites, err, truncated = paged("/sites", "sites", -(-MAX_SITES // PAGE_LIMIT))
    if err:
        out["sites_error"] = err
    if truncated or len(sites) > MAX_SITES:
        out["sites_truncated"] = True
    sites = sites[:MAX_SITES]
    out["sites"] = [str(s.get("name") or s.get("internalReference") or s.get("id")) for s in sites]

    devices: list[dict[str, Any]] = []
    for site in sites:
        sid = urllib.parse.quote(str(site.get("id") or ""), safe="")
        if not sid:
            continue
        batch, err, truncated = paged(f"/sites/{sid}/devices", "devices")
        devices.extend({**d, "_site": sid} for d in batch)
        if err:
            out["devices_error"] = err
        if truncated:
            out["devices_truncated"] = True

    fleet: list[dict[str, Any]] = []
    detail_calls = 0
    for d in devices:
        firmware = str(d.get("firmwareVersion") or "")
        if not firmware and d.get("id") and detail_calls >= DETAIL_LIMIT:
            out["firmware_detail_truncated"] = True
        elif not firmware and d.get("id"):
            detail_calls += 1
            did = urllib.parse.quote(str(d["id"]), safe="")
            detail = get(f"/sites/{d['_site']}/devices/{did}")
            dd = json_body(detail)
            if detail.get("ok") and isinstance(dd, dict):
                firmware = str(dd.get("firmwareVersion") or "")
        host = str(d.get("ipAddress") or d.get("name") or "")
        if not host:
            continue
        fleet.append({
            "name": str(d.get("name") or host),
            "host": host,
            "product": "unifi_device",
            "model": str(d.get("model") or ""),
            "version": firmware,
            "state": d.get("state"),
        })
    out["devices"] = fleet

    console = {str(entry.get("host") or "").lower(), api_host(entry).lower()} - {""}
    own = next((d for d in fleet if d["host"].lower() in console and d["version"]), None)
    if own:
        out["version"] = own["version"]
        if own["model"]:
            out["model"] = own["model"]
    return out


def unifi_local_wireguard(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    """Optional read-only local session: login → networkconf (PSK presence) → logout.

    Requires ``username`` + ``credential_env`` (local UniFi OS user). Never returns PSK material.
    ``live_verified`` stays False until a LIVE_TESTING pass.
    """
    request = request or auth_request
    user = str(entry.get("username") or "")
    password = env(entry.get("credential_env"))
    if not user or not password:
        return {"error": "local session needs username + credential_env", "live_verified": False}
    port = api_port(entry, int(entry.get("port") or 443))
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    login_body = json.dumps({"username": user, "password": password}).encode()
    login = request(entry, "POST", port, "/api/auth/login", hdrs, login_body)
    out: dict[str, Any] = {
        "endpoint": "UniFi local session networkconf",
        "login_status": login.get("status"),
        "session_closed": False,
        "peers": [],
        "live_verified": False,
    }
    if not login.get("ok"):
        out["error"] = login.get("error") or f"login failed ({login.get('status')})"
        return out
    # Carry session cookies / CSRF from login onto subsequent calls.
    sess = dict(hdrs)
    resp_hdrs = login.get("headers") or {}
    set_cookie = str(resp_hdrs.get("set-cookie") or "")
    cookies: list[str] = []
    token_cookie = ""
    for part in set_cookie.replace("\n", ",").split(","):
        nv = part.split(";", 1)[0].strip()
        if "=" not in nv:
            continue
        cookies.append(nv)
        name, _, val = nv.partition("=")
        if name.strip().upper() == "TOKEN":
            token_cookie = val.strip()
    if cookies:
        sess["Cookie"] = "; ".join(cookies)
    csrf = str(
        resp_hdrs.get("x-csrf-token")
        or resp_hdrs.get("x-updated-csrf-token")
        or ""
    )
    if not csrf and token_cookie:
        # UniFi OS often embeds csrfToken inside the TOKEN JWT payload.
        try:
            import base64

            payload = token_cookie.split(".")[1]
            pad = "=" * (-len(payload) % 4)
            data = json.loads(base64.urlsafe_b64decode(payload + pad).decode("utf-8"))
            csrf = str(data.get("csrfToken") or data.get("csrf_token") or "")
        except Exception:  # noqa: BLE001
            csrf = ""
    if csrf:
        sess["X-CSRF-Token"] = csrf
    try:
        conf = request(entry, "GET", port, "/proxy/network/api/s/default/rest/networkconf", sess)
        if not conf.get("ok"):
            out["error"] = conf.get("error") or f"networkconf failed ({conf.get('status')})"
            return out
        # Refresh CSRF if the controller rotated it on GET.
        upd = str((conf.get("headers") or {}).get("x-updated-csrf-token") or "")
        if upd:
            sess["X-CSRF-Token"] = upd
        body = json_body(conf)
        items = body if isinstance(body, list) else (body.get("data") if isinstance(body, dict) else [])
        for item in items or []:
            if not isinstance(item, dict):
                continue
            vpn = str(item.get("vpn_type") or item.get("purpose") or "").lower()
            has_psk = bool(
                item.get("x_ipsecpresharedkey")
                or item.get("x_ipsec_pre_shared_key")
                or item.get("psk")
                or item.get("wireguard_client_preshared_key")
                or item.get("wireguard_server_preshared_key")
            )
            if (
                "wireguard" in vpn
                or "ipsec" in vpn
                or "l2tp" in vpn
                or "site-to-site" in vpn
                or "site-vpn" in vpn
                or "remote-user" in vpn
                or has_psk
            ):
                out["peers"].append(
                    {
                        "name": item.get("name"),
                        "vpn_type": item.get("vpn_type") or item.get("purpose"),
                        "has_psk": has_psk,
                    }
                )
    finally:
        logout = request(entry, "POST", port, "/api/auth/logout", sess)
        out["session_closed"] = bool(logout.get("ok") or logout.get("status") in {200, 204})
        out["logout_status"] = logout.get("status")
    return out


def _legacy(entry: dict[str, Any], request: Request, port: int, out: dict[str, Any]) -> dict[str, Any]:
    out["endpoint"] = "UniFi Network legacy status"
    out["legacy"] = True
    for path in LEGACY_STATUS_PATHS:
        res = request(entry, "GET", port, path, {"Accept": "application/json"})
        ver = legacy_status_version(json_body(res)) if res.get("ok") else ""
        if ver:
            out["manager_version"] = ver
            return out
    out["error"] = "integration API not found (Network < 9.0?) and legacy status gave no version"
    return out
