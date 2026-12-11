"""Cisco ASA REST API agent — read-only.

Session: ``POST /api/tokenservices`` (HTTP Basic) returns ``X-Auth-Token``; ``DELETE /api/tokenservices/{token}``
logs out (always attempted). Every request carries ``User-Agent: REST API Agent`` as the agent requires.
Reads: ``GET /api/monitoring/device/components/version`` and, best-effort, ``GET /api/vpn/ikev2policies``.
"""

from __future__ import annotations

import base64
import re
import urllib.parse
from typing import Any

from .ike import ike_tokens
from .transport import Request, api_path, api_port, auth_request, env, failure, header, json_body, tls_mode

AGENT_UA = "REST API Agent"
TOKEN_PATH = "/api/tokenservices"
VERSION_PATH = "/api/monitoring/device/components/version"
IKEV2_PATH = "/api/vpn/ikev2policies"
EOL_NOTE = ("Cisco has ended support for the ASA REST API agent and newer ASA releases/platforms do not run it; "
            "prefer SNMPv3 sysDescr or FMC/CDO where the agent is unavailable")
_ALG_KEYS = re.compile(r"(?i)encrypt|integrit|prf|hash|group|dh")


def _alg_values(obj: dict[str, Any]) -> list[Any]:
    """Algorithm-like values from a policy object, whatever the exact field names are."""
    vals: list[Any] = []
    for k, v in obj.items():
        if not _ALG_KEYS.search(k):
            continue
        if isinstance(v, dict):
            vals.extend(_alg_values(v))
        elif isinstance(v, list):
            vals.extend(x for x in v if isinstance(x, (str, int)))
        elif isinstance(v, (str, int)) and not isinstance(v, bool):
            vals.append(v)
    return vals


def asa_status(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    request = request or auth_request
    user = str(entry.get("username") or "")
    password = env(entry.get("credential_env"))
    if not user or not password:
        return {"error": "username / credential_env not set"}
    port = api_port(entry, 443)
    out: dict[str, Any] = {"endpoint": "ASA REST API agent", "tls": tls_mode(entry) or "refused", "note": EOL_NOTE}
    basic = base64.b64encode(f"{user}:{password}".encode()).decode()
    res = request(entry, "POST", port, api_path(entry, TOKEN_PATH),
                  {"Authorization": f"Basic {basic}", "User-Agent": AGENT_UA}, b"")
    token = header(res, "X-Auth-Token")
    if not token:
        out["error"] = failure(res, "tokenservices")
        return out
    out["session"] = {"revoked": False}
    hdrs = {"X-Auth-Token": token, "User-Agent": AGENT_UA, "Accept": "application/json"}
    try:
        vres = request(entry, "GET", port, api_path(entry, VERSION_PATH), hdrs)
        body = json_body(vres)
        if isinstance(body, dict) and body.get("asaVersion"):
            out["version"] = str(body["asaVersion"])
            if body.get("deviceType"):
                out["model"] = str(body["deviceType"])
            if body.get("asdmVersion"):
                out["asdm_version"] = str(body["asdmVersion"])
            if body.get("firewallMode"):
                out["firewall_mode"] = str(body["firewallMode"])
        else:
            out["error"] = failure(vres, "version") if not vres.get("ok") else "no asaVersion in response"

        ires = request(entry, "GET", port, api_path(entry, IKEV2_PATH), hdrs)
        ibody = json_body(ires)
        items = [i for i in (ibody.get("items") or []) if isinstance(i, dict)] if isinstance(ibody, dict) else []
        if ires.get("ok") and isinstance(ibody, dict):
            rows = [{"name": i.get("name") or i.get("objectId") or i.get("priority"), "algorithms": _alg_values(i)}
                    for i in items]
            tokens = ike_tokens([r["algorithms"] for r in rows])
            out["ike"] = {"scope": "ASA IKEv2 policies (best-effort read)", "ikev2_policies": rows[:25]}
            out["algorithms"] = (["IKEv2"] if rows else []) + tokens
        else:
            out["ike"] = {"unavailable": failure(ires, "ikev2policies")}
        return out
    finally:
        rv = request(entry, "DELETE", port, api_path(entry, f"{TOKEN_PATH}/{urllib.parse.quote(token, safe='')}"),
                     {"X-Auth-Token": token, "User-Agent": AGENT_UA})
        out["session"]["revoked"] = bool(rv.get("ok"))
