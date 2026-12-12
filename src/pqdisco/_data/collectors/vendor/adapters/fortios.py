"""FortiOS REST API: status + IPsec / admin TLS / SSH KEX depth (read-only)."""

from __future__ import annotations

from typing import Any

from .transport import Request, api_path, api_port, auth_request, json_body, tls_mode

STATUS_PATH = "/api/v2/monitor/system/status"
PHASE1_PATH = "/api/v2/cmdb/vpn.ipsec/phase1-interface"
PHASE2_PATH = "/api/v2/cmdb/vpn.ipsec/phase2-interface"
GLOBAL_PATH = "/api/v2/cmdb/system/global"
SSH_CONFIG_PATH = "/api/v2/cmdb/system/ssh-config"


def fortios_status(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    request = request or auth_request
    token = _token(entry)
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


def _token(entry: dict[str, Any]) -> str | None:
    from .transport import env

    return env(entry.get("credential_env") or entry.get("api_token_env"))


def _cmdb_get(entry: dict[str, Any], path: str, request: Request) -> dict[str, Any]:
    token = _token(entry)
    if not token:
        return {"error": "credential_env not set", "endpoint": path}
    port = api_port(entry, int(entry.get("port") or 443))
    res = request(entry, "GET", port, api_path(entry, path), {"Authorization": f"Bearer {token}"})
    out: dict[str, Any] = {"endpoint": path, "status": res.get("status"), "tls": tls_mode(entry) or "refused"}
    body = json_body(res)
    if not isinstance(body, dict):
        out["error"] = res.get("error") or "unparseable response"
        return out
    results = body.get("results")
    out["results"] = results if isinstance(results, (list, dict)) else []
    return out


def fortios_ipsec_phase1(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    """Read phase1-interface proposals (no PSKs)."""
    raw = _cmdb_get(entry, PHASE1_PATH, request or auth_request)
    rows = raw.get("results") if isinstance(raw.get("results"), list) else []
    tunnels: list[dict[str, Any]] = []
    for item in rows[:50]:
        if not isinstance(item, dict):
            continue
        tunnels.append(
            {
                "name": item.get("name"),
                "ike_version": item.get("ike-version") or item.get("ike_version"),
                "proposal": item.get("proposal"),
                "dhgrp": item.get("dhgrp"),
                "has_psk": bool(item.get("psksecret") or item.get("authmethod") == "psk"),
            }
        )
    raw["tunnels"] = tunnels
    raw.pop("results", None)
    return raw


def fortios_ipsec_phase2(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    raw = _cmdb_get(entry, PHASE2_PATH, request or auth_request)
    rows = raw.get("results") if isinstance(raw.get("results"), list) else []
    tunnels: list[dict[str, Any]] = []
    for item in rows[:50]:
        if not isinstance(item, dict):
            continue
        tunnels.append(
            {
                "name": item.get("name"),
                "phase1name": item.get("phase1name"),
                "proposal": item.get("proposal"),
                "pfs": item.get("pfs"),
                "dhgrp": item.get("dhgrp"),
            }
        )
    raw["tunnels"] = tunnels
    raw.pop("results", None)
    return raw


def fortios_system_global(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    """Admin HTTPS TLS versions, strong-crypto, SSH KEX (field names from FortiOS CMDB docs)."""
    request = request or auth_request
    raw = _cmdb_get(entry, GLOBAL_PATH, request)
    results = raw.get("results") if isinstance(raw.get("results"), dict) else {}
    raw["admin_https_ssl_versions"] = results.get("admin-https-ssl-versions") or results.get(
        "admin_https_ssl_versions"
    )
    raw["strong_crypto"] = results.get("strong-crypto") or results.get("strong_crypto")
    raw["ssh_kex_algo"] = results.get("ssh-kex-algo") or results.get("ssh_kex_algo")
    raw["admin_sport"] = results.get("admin-sport") or results.get("admin_sport")
    # FortiOS 7.4.4+ moved SSH algo knobs to system/ssh-config.
    if not raw.get("ssh_kex_algo"):
        ssh = _cmdb_get(entry, SSH_CONFIG_PATH, request)
        ssh_res = ssh.get("results") if isinstance(ssh.get("results"), dict) else {}
        raw["ssh_kex_algo"] = ssh_res.get("ssh-kex-algo") or ssh_res.get("ssh_kex_algo")
        raw["ssh_config_status"] = ssh.get("status")
    raw.pop("results", None)
    return raw


def fortios_depth(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    """Combined depth read used by fingerprint_vendors (unverified live until LIVE_TESTING pass).

    Top-level keys match ``fortios_status`` so ``authenticated_probe`` still sees ``version``.
    """
    request = request or auth_request
    status = fortios_status(entry, request)
    phase1 = fortios_ipsec_phase1(entry, request)
    phase2 = fortios_ipsec_phase2(entry, request)
    glob = fortios_system_global(entry, request)
    from .ike import ike_tokens

    algs: list[str] = []
    for tun in list(phase1.get("tunnels") or []) + list(phase2.get("tunnels") or []):
        if not isinstance(tun, dict):
            continue
        # Split FortiOS multi-value fields so ike_tokens sees atomic names.
        for prop in str(tun.get("proposal") or "").replace(",", " ").split():
            low = prop.lower()
            if "prfsha1" in low or low.endswith("sha1"):
                algs.append("HMAC-SHA1-96")
            for piece in prop.replace("-", " ").split():
                if piece:
                    algs.extend(ike_tokens(piece))
        for grp in str(tun.get("dhgrp") or "").replace(",", " ").split():
            if grp.strip():
                algs.extend(ike_tokens(grp.strip()))
        ike_ver = str(tun.get("ike_version") or "").strip()
        if ike_ver in {"1", "v1", "IKEv1"}:
            algs.append("IKEv1")
        elif ike_ver in {"2", "v2", "IKEv2"}:
            algs.append("IKEv2")
    tls = str(glob.get("admin_https_ssl_versions") or "")
    for tok in tls.replace(",", " ").replace(";", " ").split():
        t = tok.strip().lower().replace("_", "")
        if t in {"tlsv10", "tlsv1-0", "tls1.0", "tlsv1.0"}:
            algs.append("TLSv1.0")
        elif t in {"tlsv11", "tlsv1-1", "tls1.1", "tlsv1.1"}:
            algs.append("TLSv1.1")
        elif t in {"tlsv12", "tlsv1-2", "tls1.2", "tlsv1.2"}:
            algs.append("TLSv1.2")
        elif t in {"tlsv13", "tlsv1-3", "tls1.3", "tlsv1.3"}:
            algs.append("TLSv1.3")
        elif tok:
            algs.append(tok)
    ssh = str(glob.get("ssh_kex_algo") or "")
    if ssh:
        algs.extend(ike_tokens(ssh))
    out = {
        **status,
        "phase1": phase1,
        "phase2": phase2,
        "global": glob,
        "live_verified": False,
    }
    if algs:
        out["algorithms"] = sorted(set(algs))
    return out
