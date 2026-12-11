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
