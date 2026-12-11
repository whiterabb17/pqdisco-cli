#!/usr/bin/env python3
"""Vendor appliance fingerprint + roadmap gap findings (live banner/API where authorized)."""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "orchestrator"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from adapters import ADAPTERS, VERIFICATION_NOTE, adapter_id  # noqa: E402
from adapters.fortios import fortios_status as _fortios_status  # noqa: E402,F401
from adapters.sfos import sfos_status as _sfos_status  # noqa: E402,F401
from adapters.transport import auth_request as _auth_request  # noqa: E402
from adapters.transport import env as _env  # noqa: E402
from adapters.transport import TLS_REQUIRED, api_host, api_path, api_port, tls_mode  # noqa: E402
from adapters.unifi import legacy_status_version  # noqa: E402
from pqdisco.artifacts import wireguard_config_fields  # noqa: E402
from pqdisco.schema import dumps_jsonl, make_finding  # noqa: E402
from pqdisco.score import load_rules  # noqa: E402
from pqdisco.versions import evaluate_gates, parse_version  # noqa: E402

CONFIDENCE_LIVE = 0.85
CONFIDENCE_PROFILE_ONLY = 0.5
_LIVE_PROBE_TIMEOUT = 3.0
_MANAGEMENT_HTTPS_PORTS = (443, 8443, 4433)
_SECRET_EVIDENCE_KEYS = frozenset(
    {
        "api_token",
        "api_key",
        "authorization",
        "bearer",
        "password",
        "psk",
        "shared_key",
        "token",
    }
)


def _parse_version_tuple(version: str) -> tuple[int, ...]:
    """Parse dotted numeric version; ignore trailing labels. Empty → (0,)."""
    parts: list[int] = []
    for tok in re.split(r"[^\d]+", str(version or "")):
        if tok.isdigit():
            parts.append(int(tok))
        if len(parts) >= 4:
            break
    return tuple(parts) if parts else (0,)


def _banner(host: str, port: int, timeout: float = _LIVE_PROBE_TIMEOUT) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = sock.recv(512)
            return data.decode("utf-8", errors="replace").strip()
    except Exception as exc:
        return f"error:{exc}"


def _resolve_api_token(entry: dict[str, Any]) -> tuple[str | None, str | None]:
    """Return (token value, env var name for evidence). Never persist the raw token."""
    env_name = str(entry.get("api_token_env") or "").strip()
    if not env_name and str(entry.get("name") or "").lower() in {"unifi", "ubiquiti"}:
        env_name = "UNIFI_API_KEY"
    if env_name:
        val = os.environ.get(env_name)
        if val:
            return val, env_name
        return None, env_name
    return None, None


def _https_get(
    host: str,
    port: int,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = _LIVE_PROBE_TIMEOUT,
) -> dict[str, Any]:
    """GET over HTTPS; management appliances often use self-signed certs."""
    url = f"https://{host}:{port}{path}"
    hdrs = dict(headers or {})
    hdrs.setdefault("User-Agent", "pqdisco-vendor-fingerprint/1.0")
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(4096).decode("utf-8", errors="replace")
            resp_headers = {k: v for k, v in resp.headers.items()}
            return {
                "ok": True,
                "status": getattr(resp, "status", 200),
                "url": url,
                "headers": resp_headers,
                "body_snippet": body[:1200],
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(4096).decode("utf-8", errors="replace") if exc.fp else ""
        return {
            "ok": False,
            "status": exc.code,
            "url": url,
            "headers": dict(exc.headers.items()) if exc.headers else {},
            "body_snippet": body[:1200],
            "error": f"http:{exc.code}",
        }
    except Exception as exc:
        return {"ok": False, "url": url, "error": f"error:{exc}"}


def _extract_version_from_text(text: str) -> str | None:
    if not text:
        return None
    patterns = [
        r"(?:version|ver|firmware|release)[\"'\s:=>]+([0-9]+(?:\.[0-9]+){1,4})",
        r"ASA\s+Version\s+([0-9]+(?:\.[0-9]+)+)",
        r"SFOS\s+([0-9]+(?:\.[0-9]+)+)",
        r"FortiOS\s+v?([0-9]+(?:\.[0-9]+)+)",
        r"\"version\"\s*:\s*\"([^\"]+)\"",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.I)
        if m:
            return m.group(1).strip()
    return None


def _is_probeable_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if not h or h in {"unknown", "localhost", "127.0.0.1", "::1"}:
        return False
    if h.startswith("example.") or h.endswith(".example"):
        return False
    return True


def _sanitize_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
    """Remove secret material from evidence; keep env var names only."""
    out: dict[str, Any] = {}
    for k, v in evidence.items():
        kl = k.lower()
        if kl in _SECRET_EVIDENCE_KEYS:
            out[k] = "[REDACTED]"
            continue
        if isinstance(v, dict):
            if kl == "headers":
                redacted_h: dict[str, str] = {}
                for hk, hv in v.items():
                    if hk.lower() == "authorization":
                        redacted_h[hk] = "[REDACTED]"
                    else:
                        redacted_h[hk] = hv
                out[k] = redacted_h
            else:
                out[k] = _sanitize_evidence(v)
            continue
        if isinstance(v, str) and re.search(r"(?i)bearer\s+[a-z0-9._\-]{8,}", v):
            out[k] = re.sub(r"(?i)bearer\s+[a-z0-9._\-]+", "Bearer [REDACTED]", v)
            continue
        out[k] = v
    return out


def _probe_live(entry: dict[str, Any], checklist: dict[str, Any] | None = None) -> tuple[dict[str, Any], bool]:
    """SSH banner + HTTPS management probes. Returns (live evidence, had_live_signal)."""
    host = str(entry.get("host") or "")
    if not _is_probeable_host(host):
        return {}, False

    name = str(entry.get("name") or "unknown").lower()
    live: dict[str, Any] = {"probe": "live"}
    live_signal = False

    ssh_port = int(entry.get("ssh_port") or 22)
    if name in {"cisco", "unifi", "ubiquiti", "sophos", "fortinet", "fortigate"}:
        banner = _banner(host, ssh_port)
        live["ssh_banner"] = banner
        if banner and not banner.startswith("error:"):
            live_signal = True
            ver = _extract_version_from_text(banner)
            if ver:
                live["version_from_banner"] = ver

    mgmt_ports: list[int] = []
    profile_port = int(entry.get("port") or entry.get("tls_port") or 0)
    if profile_port:
        mgmt_ports.append(profile_port)
    for p in _MANAGEMENT_HTTPS_PORTS:
        if p not in mgmt_ports:
            mgmt_ports.append(p)

    https_hits: list[dict[str, Any]] = []
    for port in mgmt_ports:
        hit = _https_get(host, port, "/")
        if hit.get("ok") or hit.get("headers"):
            https_hits.append(hit)
            if hit.get("ok") or (hit.get("headers") or {}).get("Server"):
                live_signal = True
            srv = (hit.get("headers") or {}).get("Server") or (hit.get("headers") or {}).get("server")
            if srv and name in {"cisco", "sophos", "fortinet", "fortigate"}:
                live.setdefault("server_headers", []).append({"port": port, "server": srv})
            ver = _extract_version_from_text(
                (hit.get("body_snippet") or "") + " " + str(srv or "")
            )
            if ver:
                live.setdefault("version_from_https", ver)

    if https_hits:
        live["https_probes"] = [
            {
                "url": h.get("url"),
                "status": h.get("status"),
                "error": h.get("error"),
                "server": (h.get("headers") or {}).get("Server")
                or (h.get("headers") or {}).get("server"),
            }
            for h in https_hits[:3]
        ]

    if name in {"unifi", "ubiquiti"}:
        token, env_name = _resolve_api_token(entry)
        if env_name:
            live["api_token_env"] = env_name
            live["api_token_present"] = bool(token)
        if token and entry.get("appliance_api"):
            live["api_token_withheld"] = "sent only by the unifi integration API adapter (appliance_api)"
            token = None
        elif token and not (checklist or {}).get(APPLIANCE_API_FLAG):
            live["api_token_withheld"] = f"authorization.checklist.{APPLIANCE_API_FLAG} not true"
            token = None
        elif token and tls_mode(entry) is None:
            live["api_token_withheld"] = "tls verification required (api_ca_bundle / api_cert_sha256 / api_insecure_tls)"
            token = None
        unifi_paths = ("/api/status", "/status")
        unifi_port = profile_port if profile_port else 443
        unifi_results: list[dict[str, Any]] = []
        for path in unifi_paths:
            if token:
                res = _auth_request(entry, "GET", api_port(entry, unifi_port), api_path(entry, path),
                                    {"Authorization": f"Bearer {token}"})
            else:
                res = _https_get(host, unifi_port, path)
            unifi_results.append(
                {
                    "path": path,
                    "status": res.get("status"),
                    "ok": res.get("ok"),
                    "error": res.get("error"),
                }
            )
            if res.get("ok") or res.get("body_snippet"):
                live_signal = True
                ver = _extract_version_from_text(res.get("body_snippet") or "")
                if ver:
                    live["version_from_unifi"] = ver
                if res.get("body_snippet"):
                    try:
                        parsed = json.loads(res["body_snippet"])
                        legacy_ver = legacy_status_version(parsed)
                        if legacy_ver:
                            live["version_from_unifi"] = legacy_ver
                        if isinstance(parsed, dict):
                            for key in ("version", "firmware", "ubnt_version"):
                                if parsed.get(key):
                                    live["unifi_status"] = {
                                        k: parsed.get(k)
                                        for k in ("version", "firmware", "ubnt_version", "host")
                                        if parsed.get(k)
                                    }
                                    break
                    except json.JSONDecodeError:
                        pass
        live["unifi_api"] = unifi_results

    return _sanitize_evidence(live), live_signal


APPLIANCE_API_FLAG = "authenticated_appliance_api"
SNMP_FLAG = "snmp_v3_read"
_SYSDESCR_OID = "1.3.6.1.2.1.1.1.0"


SNMP_AUTH_PROTOCOLS = {
    "sha": "usmHMACSHAAuthProtocol",
    "sha256": "usmHMAC192SHA256AuthProtocol",
    "sha512": "usmHMAC384SHA512AuthProtocol",
}
# aes256 = standard (Blumenthal) key extension; aes256c = Cisco/Reeder variant (Net-SNMP AES-256C).
SNMP_PRIV_PROTOCOLS = {
    "aes128": "usmAesCfb128Protocol",
    "aes256": "usmAesBlumenthalCfb256Protocol",
    "aes256c": "usmAesCfb256Protocol",
}


class SnmpQueryError(Exception):
    """SNMP GET failed; message is safe for evidence (no keys)."""


def _snmp_result(err_ind: Any, err_status: Any, binds: Any) -> str:
    if err_ind:
        raise SnmpQueryError(str(err_ind)[:200])
    if err_status:
        pretty = getattr(err_status, "prettyPrint", None)
        raise SnmpQueryError(str(pretty() if pretty else err_status)[:200])
    return str(binds[0][1]) if binds else ""


def _snmp_usm(hl: Any, p: dict[str, Any]) -> Any:
    auth, priv = getattr(hl, p["auth_const"], None), getattr(hl, p["priv_const"], None)
    if auth is None or priv is None:
        raise SnmpQueryError(f"installed pysnmp lacks {p['auth_protocol']}/{p['priv_protocol']}")
    return hl.UsmUserData(p["user"], p["auth_key"], p["priv_key"], auth, priv)


def _snmp_get_v3arch(hl: Any, p: dict[str, Any]) -> str:
    """pysnmp >= 7: ``pysnmp.hlapi.v3arch.asyncio`` (awaitable get_cmd)."""
    import asyncio

    async def query() -> tuple[Any, ...]:
        engine = hl.SnmpEngine()
        try:
            target = await hl.UdpTransportTarget.create((p["host"], p["port"]), timeout=3, retries=1)
            return await hl.get_cmd(engine, _snmp_usm(hl, p), target, hl.ContextData(),
                                    hl.ObjectType(hl.ObjectIdentity(p["oid"])))
        finally:
            close = getattr(engine, "close_dispatcher", None)
            if callable(close):
                close()

    err_ind, err_status, _idx, binds = asyncio.run(query())
    return _snmp_result(err_ind, err_status, binds)


def _snmp_get_legacy(hl: Any, p: dict[str, Any]) -> str:
    """pysnmp 4.x / 5.x synchronous ``pysnmp.hlapi.getCmd``."""
    err_ind, err_status, _idx, binds = next(hl.getCmd(
        hl.SnmpEngine(), _snmp_usm(hl, p),
        hl.UdpTransportTarget((p["host"], p["port"]), timeout=3, retries=1),
        hl.ContextData(), hl.ObjectType(hl.ObjectIdentity(p["oid"])),
    ))
    return _snmp_result(err_ind, err_status, binds)


def snmp_backend() -> tuple[str, Any] | None:
    """(name, query fn) for the installed pysnmp, preferring the v3arch asyncio API."""
    try:
        import pysnmp.hlapi.v3arch.asyncio as hl  # type: ignore[import-not-found]

        if hasattr(hl, "get_cmd"):
            return "v3arch_asyncio", lambda p: _snmp_get_v3arch(hl, p)
    except Exception:  # noqa: BLE001
        pass
    try:
        import pysnmp.hlapi as legacy  # type: ignore[import-not-found]

        if hasattr(legacy, "getCmd"):
            return "legacy_hlapi", lambda p: _snmp_get_legacy(legacy, p)
    except Exception:  # noqa: BLE001
        pass
    return None


def _snmp_sysdescr(entry: dict[str, Any], backend: tuple[str, Any] | None = None) -> dict[str, Any]:
    """SNMPv3 authPriv GET sysDescr.0 via pysnmp (optional ``snmp`` extra)."""
    cfg = entry.get("snmp_v3") or {}
    user = str(cfg.get("username") or "")
    auth_key, priv_key = _env(cfg.get("auth_env")), _env(cfg.get("priv_env"))
    if not (user and auth_key and priv_key):
        return {"error": "snmp_v3 username / auth_env / priv_env not set"}
    auth_name = str(cfg.get("auth_protocol") or "sha256").lower()
    priv_name = str(cfg.get("priv_protocol") or "aes128").lower()
    out: dict[str, Any] = {"auth_protocol": auth_name, "priv_protocol": priv_name}
    if auth_name not in SNMP_AUTH_PROTOCOLS:
        return {**out, "error": f"unsupported auth_protocol (use {', '.join(SNMP_AUTH_PROTOCOLS)})"}
    if priv_name not in SNMP_PRIV_PROTOCOLS:
        return {**out, "error": f"unsupported priv_protocol (use {', '.join(SNMP_PRIV_PROTOCOLS)})"}
    backend = backend or snmp_backend()
    if backend is None:
        return {**out, "error": 'pysnmp not installed (pip install "pqdisco[snmp]")'}
    out["backend"] = backend[0]
    params = {
        "host": str(entry.get("host")), "port": int(cfg.get("port") or 161), "oid": _SYSDESCR_OID,
        "user": user, "auth_key": auth_key, "priv_key": priv_key,
        "auth_protocol": auth_name, "priv_protocol": priv_name,
        "auth_const": SNMP_AUTH_PROTOCOLS[auth_name], "priv_const": SNMP_PRIV_PROTOCOLS[priv_name],
    }
    try:
        descr = backend[1](params)
    except SnmpQueryError as exc:
        return {**out, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {**out, "error": f"error:{type(exc).__name__}"}
    return {**out, "sys_descr": descr[:300],
            "version": _sysdescr_version(descr) or _extract_version_from_text(descr)}


def _sysdescr_version(descr: str) -> str | None:
    m = re.search(r"Version\s+([0-9]+(?:\.[0-9]+)+(?:\([0-9]+\))?[0-9a-z]*)", descr or "", re.I)
    return m.group(1) if m else None


def prefer_version(known: str, authenticated: str) -> str:
    """Authenticated version wins unless it is only a coarser prefix of the known one (21.5 vs 21.5 MR1)."""
    a, k = parse_version(authenticated), parse_version(known)
    if a is None:
        return known
    if k is not None and len(a) < len(k) and k[: len(a)] == a:
        return known
    return authenticated


def authenticated_probe(
    entry: dict[str, Any],
    checklist: dict[str, Any] | None,
    *,
    fortios=None,
    sfos=None,
    snmp=None,
    adapter=None,
) -> dict[str, Any]:
    """Opt-in read-only authenticated lookup. Requires device opt-in, authorization flag and a TLS mode."""
    checklist = checklist or {}
    name = str(entry.get("name") or "").lower()
    out: dict[str, Any] = {}

    def run(fn) -> dict[str, Any]:
        try:
            return fn(entry)
        except Exception as exc:  # noqa: BLE001 — one device's adapter must not abort the collector
            return {"error": f"error:{type(exc).__name__}"}

    if entry.get("appliance_api"):
        key = adapter_id(entry)
        overrides = {"fortios": fortios, "sfos": sfos}
        if not checklist.get(APPLIANCE_API_FLAG):
            out["appliance_api"] = {"skipped": f"authorization.checklist.{APPLIANCE_API_FLAG} not true"}
        elif key is None and adapter is None:
            out["appliance_api"] = {"skipped": f"no read-only API adapter for {name}"}
        elif tls_mode(entry) is None:
            out["appliance_api"] = {"skipped": TLS_REQUIRED, "adapter": key}
        else:
            res = run(adapter or overrides.get(key or "") or ADAPTERS[key])
            out["appliance_api"] = {**res, "adapter": key, "verification": VERIFICATION_NOTE}
    if entry.get("snmp_v3"):
        if not checklist.get(SNMP_FLAG):
            out["snmp_v3"] = {"skipped": f"authorization.checklist.{SNMP_FLAG} not true"}
        else:
            out["snmp_v3"] = run(snmp or _snmp_sysdescr)
    for src in ("appliance_api", "snmp_v3"):
        ver = (out.get(src) or {}).get("version")
        if ver:
            out["authenticated_version"] = str(ver)
            out["version_source"] = src
            break
    if entry.get("credential_env"):
        out["credential_env"] = str(entry["credential_env"])
    return out


_ROT_VENDOR_ALIASES = {"ubiquiti": "unifi", "fortigate": "fortinet"}


def rot_assessment(name: str, product: str, model: str, table: dict[str, Any]) -> dict[str, Any] | None:
    """Map vendor hardware generation to a root-of-trust status + scoring token."""
    vendor = _ROT_VENDOR_ALIASES.get(name, name)
    haystack = f"{product} {model}".strip().lower()
    if not haystack:
        return None
    for row in table.get(vendor) or []:
        try:
            if re.search(str(row.get("pattern") or "$^"), haystack, re.I):
                status = str(row.get("status") or "verify")
                return {
                    "vendor": vendor,
                    "generation": row.get("generation"),
                    "status": status,
                    "token": f"rot:{vendor}:{status}",
                    "immutable": status in {"pre-2025", "legacy"},
                    "source": "hardware_table",
                }
        except re.error:
            continue
    return None


_FLEET_LIMIT = 500


def assess_vendor_findings(
    entry: dict[str, Any],
    roadmaps: dict[str, Any],
    rot_table: dict[str, Any] | None = None,
    checklist: dict[str, Any] | None = None,
    skip_hosts: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Vendor finding for the profiled row plus one finding per fleet device a manager API reported.

    Fleet devices whose host is in ``skip_hosts`` (profiled separately or already reported by another
    manager row) are not duplicated; emitted fleet hosts are added to ``skip_hosts``.
    """
    name = str(entry.get("name") or "unknown").lower()
    host = str(entry.get("host") or "unknown")
    product = str(entry.get("product") or "")
    version = str(entry.get("version") or "")
    port = int(entry.get("ssh_port") or entry.get("port") or (22 if name in {"cisco", "unifi"} else 443))

    live_evidence, live_signal = _probe_live(entry, checklist)
    if live_signal:
        if live_evidence.get("version_from_banner") and not version:
            version = str(live_evidence["version_from_banner"])
        elif live_evidence.get("version_from_https") and not version:
            version = str(live_evidence["version_from_https"])
        elif live_evidence.get("version_from_unifi") and not version:
            version = str(live_evidence["version_from_unifi"])
    auth_evidence = authenticated_probe(entry, checklist) if (
        entry.get("appliance_api") or entry.get("snmp_v3")
    ) else {}
    if auth_evidence.get("authenticated_version"):
        version = prefer_version(version, auth_evidence["authenticated_version"])
        live_signal = True
    api = auth_evidence.get("appliance_api") or {}
    reported = [d for d in api.get("devices") or [] if isinstance(d, dict)]
    devices = reported[:_FLEET_LIMIT]
    if reported:
        api["devices"] = [{k: d.get(k) for k in ("name", "host", "model", "version") if d.get(k)} for d in devices]
        api["device_count"] = len(reported)
        if len(reported) > len(devices):
            api["devices_truncated"] = True

    evidence: dict[str, Any] = {
        "vendor": name,
        "product": product,
        "version": version,
        "port": port,
        "source": "live" if live_signal else "profile",
    }
    evidence.update(live_evidence)
    if auth_evidence:
        evidence["authenticated"] = auth_evidence
    api_tokens = [str(a) for a in api.get("algorithms") or [] if a]
    findings = [_vendor_finding(entry, roadmaps, rot_table, version, evidence, live_signal, api_tokens)]

    managed_by = api_host(entry) or host
    own_hosts = {host.lower(), managed_by.lower()}
    seen = skip_hosts if skip_hosts is not None else set()
    for dev in devices:
        dev_host = str(dev.get("host") or dev.get("name") or "").strip()
        if not dev_host or dev_host.lower() in own_hosts or dev_host.lower() in seen:
            continue
        seen.add(dev_host.lower())
        child = {
            "name": name,
            "host": dev_host,
            "product": str(dev.get("product") or ""),
            "version": str(dev.get("version") or ""),
            "model": str(dev.get("model") or ""),
            "device": str(dev.get("name") or dev_host),
            **{k: entry[k] for k in ("criticality", "role") if entry.get(k)},
        }
        dev_evidence = {
            "vendor": name,
            "product": child["product"],
            "version": child["version"],
            "model": child["model"],
            "source": "appliance_api_fleet",
            "managed_by": managed_by,
            "adapter": api.get("adapter"),
            "verification": VERIFICATION_NOTE,
        }
        findings.append(_vendor_finding(child, roadmaps, rot_table, child["version"], dev_evidence, True,
                                        [str(a) for a in dev.get("algorithms") or [] if a]))
    return findings


def assess_vendor(
    entry: dict[str, Any],
    roadmaps: dict[str, Any],
    rot_table: dict[str, Any] | None = None,
    checklist: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Finding for the profiled vendor row only (fleet devices: :func:`assess_vendor_findings`)."""
    return assess_vendor_findings(entry, roadmaps, rot_table, checklist)[0]


def _vendor_finding(
    entry: dict[str, Any],
    roadmaps: dict[str, Any],
    rot_table: dict[str, Any] | None,
    version: str,
    evidence: dict[str, Any],
    live_signal: bool,
    extra_tokens: list[str],
) -> dict[str, Any]:
    name = str(entry.get("name") or "unknown").lower()
    host = str(entry.get("host") or "unknown")
    product = str(entry.get("product") or "")
    algorithms = [name, product or "appliance"]

    rm = roadmaps.get(name) or roadmaps.get("unifi" if name == "ubiquiti" else name) or {}
    gates = rm.get("version_gates") or {}
    notes: list[str] = []
    if name == "cisco" and version:
        algorithms.append(f"cisco-{version}")
        if version.startswith("9.12"):
            algorithms.append("cisco-9.12")
        if version.startswith("9.14"):
            algorithms.append("cisco-9.14")
        if version.startswith("9.16"):
            algorithms.append("cisco-9.16")
        if version.startswith("9.17"):
            algorithms.append("cisco-9.17")
        pl = product.lower()
        if pl in {"ios-xe", "iosxe"} and version.startswith("17"):
            algorithms.append("ios-xe 17")
        if pl in {"ftd", "firepower", "asa"}:
            algorithms.append(f"product:{pl}")
        if _parse_version_tuple(version) >= (26, 0):
            algorithms.append("ios-xe-26")
    if name == "sophos":
        algorithms.append("sophos")
        pl = product.lower()
        if pl in {"xg", "sg"}:
            algorithms.append("legacy_hardware")
            algorithms.append("sophos xg" if pl == "xg" else "sophos sg")
            notes.append("XG/SG cannot run SFOS 22 — migrate to XGS for PQC detect")
        if pl in {"xgs", "xg", "sg"}:
            algorithms.append(f"product:{pl}")
        if version.startswith("22"):
            notes.append("SFOS 22+ — enable PQC detect/control; IPsec ML-KEM may still be in progress")
    if name == "acronis":
        algorithms.append("acronis")
        algorithms.append("AES-256_at_rest_documented")
        notes.append("No public NIST PQC roadmap — LATICE questionnaire required")
    if name in {"unifi", "ubiquiti"}:
        algorithms.append("unifi")
        algorithms.append("Curve25519_likely_vpn")
        if product.lower() in {"udm", "udm-pro", "udm-se", "dream machine"}:
            algorithms.append("udm")
        notes.append("No official PQ roadmap — check WireGuard PSK; dual-home sensitive tunnels")
    if name in {"fortinet", "fortigate"}:
        algorithms.append("fortinet")
        notes.append("Confirm FortiOS PQC/hybrid roadmap with vendor; inventory admin TLS and IPsec proposals")
    if name in {"palo_alto", "paloalto", "pan-os"}:
        algorithms.append("palo_alto")
        notes.append("Confirm PAN-OS PQ roadmap; inventory IKE/TLS on management and gateways")
    for tok in extra_tokens:
        if tok not in algorithms:
            algorithms.append(tok)

    for g in evaluate_gates(gates, product, version):
        state = {True: "met", False: "NOT met", None: "unknown (no version)"}[g["met"]]
        notes.append(f"Gate {g['gate']} ≥{g['required']} {state} — {g['unlocks']}")

    rot = rot_assessment(name, product, str(entry.get("model") or ""), rot_table or {})
    if rot:
        evidence["rot"] = rot
        algorithms.append(rot["token"])
        if rot["status"] == "pre-2025":
            algorithms.append("pre-2025")
        notes.append(f"Root of trust: {rot['generation']} — {rot['status']}")

    upgrade_path = rm.get("next_gates") or rm.get("enable_now") or []
    if upgrade_path:
        evidence["upgrade_path"] = list(upgrade_path)[:6]
    evidence["notes"] = notes
    evidence["roadmap_commitment"] = rm.get("commitment")
    for k in ("device", "criticality", "role"):
        if entry.get(k):
            evidence[k] = entry[k]
    extra: dict[str, Any] = {"vendor_name": name, "product": product, "version": version}
    if entry.get("criticality"):
        extra["criticality"] = entry["criticality"]
    if entry.get("device"):
        extra["device_name"] = entry["device"]
    if entry.get("role"):
        extra["role"] = entry["role"]

    confidence = CONFIDENCE_LIVE if live_signal else CONFIDENCE_PROFILE_ONLY
    f = make_finding(
        host=host,
        surface="vendor",
        algorithms=algorithms,
        evidence=_sanitize_evidence(evidence),
        collector="vendor.fingerprint",
        key=f"{name}:{host}",
        extra=extra,
        confidence=confidence,
    )
    if rm:
        f["vendor_roadmap"] = {
            "vendor": name,
            "commitment": rm.get("commitment"),
            "enable_now": rm.get("enable_now"),
            "gaps": rm.get("gaps"),
            "next_gates": rm.get("next_gates"),
        }
    return f


def collect(profile: dict[str, Any], rules_dir: Path) -> list[dict[str, Any]]:
    rules = load_rules(rules_dir)
    roadmaps = rules.get("vendor") or {}
    rot_table = (rules.get("unsupported") or {}).get("rot_hardware") or {}
    checklist = (profile.get("authorization") or {}).get("checklist") or {}
    findings = []
    rows = [e for e in profile.get("vendors") or [] if isinstance(e, dict)]
    profiled = {str(e.get("host") or "").lower() for e in rows} - {""}
    for entry in rows:
        findings.extend(assess_vendor_findings(entry, roadmaps, rot_table, checklist, profiled))
    for path in profile.get("wireguard_configs") or []:
        p = Path(path)
        if p.exists():
            algs, evidence = wireguard_config_fields(p)
        else:
            algs, evidence = ["WireGuard", "config_missing"], {"path": str(p)}
        path_l = str(p).lower()
        extra: dict[str, Any] = {}
        if "unifi" in path_l or "ubiquiti" in path_l or "udm" in path_l:
            extra["vendor_name"] = "unifi"
        findings.append(
            make_finding(
                host=str(profile.get("profile_name") or "local"),
                surface="config",
                algorithms=algs,
                evidence=evidence,
                collector="vendor.wireguard",
                key=str(p),
                extra=extra or None,
            )
        )
    return findings


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("--rules", default=str(_ROOT / "rules"))
    ap.add_argument("-o", "--output", required=True)
    args = ap.parse_args()
    from pqdisco.profile import load_customer_profile

    profile = load_customer_profile(Path(args.profile))
    findings = collect(profile, Path(args.rules))
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(dumps_jsonl(findings), encoding="utf-8")
    print(f"Wrote {len(findings)} vendor findings to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())