"""FortiOS REST API: read-only ``GET /api/v2/monitor/system/status`` with a bearer API token."""

from __future__ import annotations

from typing import Any

from .transport import Request, api_path, api_port, auth_request, env, json_body, tls_mode

STATUS_PATH = "/api/v2/monitor/system/status"


def fortios_status(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    request = request or auth_request
    token = env(entry.get("credential_env") or entry.get("api_token_env"))
    if not token:
        return {"error": "credential_env not set"}
    port = api_port(entry, int(entry.get("port") or 443))
    res = request(entry, "GET", port, api_path(entry, STATUS_PATH), {"Authorization": f"Bearer {token}"})
    out: dict[str, Any] = {"endpoint": STATUS_PATH, "status": res.get("status"), "tls": tls_mode(entry) or "refused"}
    body = json_body(res)
    if not isinstance(body, dict):
        out["error"] = res.get("error") or "unparseable response"
        return out
    results = body.get("results") if isinstance(body.get("results"), dict) else {}
    ver = str(body.get("version") or results.get("version") or "").lstrip("vV")
    if ver:
        out["version"] = ver
        if body.get("build"):
            out["build"] = str(body["build"])
    if results.get("model_name") or results.get("model"):
        out["model"] = str(results.get("model_name") or results.get("model"))
    if not ver:
        out["error"] = res.get("error") or "no version in response"
    return out
