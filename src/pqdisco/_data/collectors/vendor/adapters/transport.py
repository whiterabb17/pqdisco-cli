"""Credential-carrying HTTPS for appliance adapters: TLS mode gate, pinning, endpoint resolution."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import ssl
import urllib.parse
from typing import Any, Callable

TIMEOUT = 5.0
MAX_BODY = 1 << 20
USER_AGENT = "pqdisco-vendor-fingerprint/1.0"
TLS_REQUIRED = "tls verification required (api_ca_bundle / api_cert_sha256 / api_insecure_tls)"
VERIFICATION_NOTE = "built from published API docs; fixture-tested, unverified on live hardware"

Request = Callable[..., dict[str, Any]]


def env(name: Any) -> str | None:
    n = str(name or "").strip()
    return os.environ.get(n) if n else None


def tls_mode(entry: dict[str, Any]) -> str | None:
    """How credentials are protected in transit; None = refuse to send credentials."""
    if entry.get("api_cert_sha256"):
        return "pinned"
    if entry.get("api_ca_bundle"):
        return "ca_bundle"
    if entry.get("api_insecure_tls") is True:
        return "insecure_opt_in"
    return None


def _base_url(entry: dict[str, Any]) -> urllib.parse.SplitResult | None:
    raw = str(entry.get("api_base_url") or "").strip()
    if not raw:
        return None
    return urllib.parse.urlsplit(raw if "://" in raw else f"https://{raw}")


def api_host(entry: dict[str, Any]) -> str:
    """Management endpoint host: api_base_url host, else api_host (e.g. FMC), else the device host."""
    base = _base_url(entry)
    if base is not None and base.hostname:
        return base.hostname
    return str(entry.get("api_host") or entry.get("host") or "")


def api_port(entry: dict[str, Any], default: int) -> int:
    base = _base_url(entry)
    if base is not None and base.port:
        return base.port
    return int(entry.get("api_port") or default)


def api_path(entry: dict[str, Any], path: str) -> str:
    base = _base_url(entry)
    prefix = base.path.rstrip("/") if base is not None else ""
    return f"{prefix}{path}"


def auth_request(
    entry: dict[str, Any], method: str, port: int, path: str,
    headers: dict[str, str], body: bytes | None = None, timeout: float = TIMEOUT,
) -> dict[str, Any]:
    """HTTPS request carrying credentials. Verifies the server (CA bundle or SHA-256 pin) before sending.

    Returns ok/status/body_snippet (body up to 1 MiB) and lower-cased response headers.
    """
    mode = tls_mode(entry)
    if mode is None:
        return {"ok": False, "error": TLS_REQUIRED}
    base = _base_url(entry)
    if base is not None and base.scheme != "https":
        return {"ok": False, "error": "api_base_url must be https — credentials not sent"}
    host = api_host(entry)
    if not host:
        return {"ok": False, "error": "no api host"}
    try:
        if mode == "ca_bundle":
            ctx = ssl.create_default_context(cafile=str(entry["api_ca_bundle"]))
            ctx.check_hostname = bool(entry.get("api_check_hostname", True))
        else:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    except (OSError, ssl.SSLError, ValueError) as exc:
        return {"ok": False, "error": f"tls:ca_bundle unusable ({type(exc).__name__})"}
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    try:
        conn.connect()
        if mode == "pinned":
            der = conn.sock.getpeercert(binary_form=True) or b""
            want = re.sub(r"[^0-9a-f]", "", str(entry["api_cert_sha256"]).lower())
            if hashlib.sha256(der).hexdigest() != want:
                return {"ok": False, "error": "certificate pin mismatch — credentials not sent"}
        hdrs = {"User-Agent": USER_AGENT, **headers}
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        text = resp.read(MAX_BODY).decode("utf-8", errors="replace")
        return {
            "ok": 200 <= resp.status < 300,
            "status": resp.status,
            "body_snippet": text,
            "headers": {k.lower(): v for k, v in resp.getheaders()},
        }
    except ssl.SSLError as exc:
        return {"ok": False, "error": f"tls:{exc.reason or type(exc).__name__}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"error:{type(exc).__name__}"}
    finally:
        conn.close()


def json_body(res: dict[str, Any]) -> Any:
    """Parsed JSON body or None."""
    try:
        return json.loads(res.get("body_snippet") or "")
    except (json.JSONDecodeError, TypeError):
        return None


def header(res: dict[str, Any], name: str) -> str:
    return str((res.get("headers") or {}).get(name.lower()) or "")


def failure(res: dict[str, Any], what: str) -> str:
    """Evidence-safe failure reason (never echoes the response body)."""
    if res.get("error"):
        return str(res["error"])
    return f"{what}: http {res.get('status')}" if res.get("status") else f"{what}: no response"
