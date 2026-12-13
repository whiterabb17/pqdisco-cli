"""Customer profile loading and expansion into probe/vendor targets."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

# Opt-in authenticated version lookup settings carried from devices[] / vendors[] onto vendor rows.
VENDOR_PROBE_KEYS = (
    "model", "appliance_api", "api_port", "credential_env", "username", "api_token_env", "snmp_v3",
    "api_ca_bundle", "api_cert_sha256", "api_insecure_tls", "api_check_hostname",
    "api_host", "api_base_url", "api_flavor",
    "appliance_depth", "local_session",
)


def _probe_settings(src: dict[str, Any]) -> dict[str, Any]:
    return {k: src[k] for k in VENDOR_PROBE_KEYS if src.get(k) is not None and src.get(k) != ""}


def load_customer_profile(path: Path) -> dict[str, Any]:
    from pqdisco.fsutil import read_yaml

    data = read_yaml(path)
    if not isinstance(data, dict):
        data = {}
    return expand_profile(data)


def expand_profile(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize customer profile: derive tls_targets, ssh_targets, vendors from devices[]."""
    profile = dict(raw)
    customer = profile.get("customer") or {}
    if customer.get("name") and not profile.get("organization"):
        profile["organization"] = customer["name"]
    if customer.get("id") and not profile.get("profile_name"):
        profile["profile_name"] = customer["id"]
    elif customer.get("name") and not profile.get("profile_name"):
        profile["profile_name"] = customer["name"]

    devices = list(profile.get("devices") or [])
    tls_targets = list(profile.get("tls_targets") or [])
    ssh_targets = list(profile.get("ssh_targets") or [])
    # Active IKE probes come only from devices with probes.ike: true (no free-form target list).
    ike_targets: list[dict[str, Any]] = []
    # Preserve explicit vendors[] LATICE fields before rebuilding from devices
    explicit_vendors = [
        dict(v) for v in (profile.get("vendors") or []) if isinstance(v, dict) and v.get("name")
    ]
    latice_by_name: dict[str, dict[str, Any]] = {}
    for v in explicit_vendors:
        key = str(v.get("name") or "").strip().lower()
        if not key:
            continue
        latice_by_name[key] = {
            **{
                k: v[k]
                for k in ("latice_status", "latice_notes", "latice_updated_at")
                if k in v and v[k] is not None
            },
            **_probe_settings(v),
        }
    vendors: list[dict[str, Any]] = []

    device_index: dict[str, dict[str, Any]] = {}

    for d in devices:
        if not isinstance(d, dict):
            continue
        name = str(d.get("name") or d.get("hostname") or d.get("ip") or "device")
        ip = str(d.get("ip") or d.get("hostname") or "")
        host = str(d.get("hostname") or d.get("ip") or name)
        probes = d.get("probes") or {}
        # Default probes by role
        role = str(d.get("role") or "other").lower()
        tls_default = role in {
            "web",
            "app",
            "firewall",
            "vpn",
            "wifi_controller",
            "backup",
            "windows_server",
            "linux_server",
            "pki",
        }
        ssh_default = role in {
            "linux_server",
            "firewall",
            "switch",
            "router",
            "wifi_controller",
            "vpn",
        }
        do_tls = probes.get("tls", tls_default)
        do_ssh = probes.get("ssh", ssh_default)
        device_conn_meta = _device_connection_meta(d)
        if do_tls and (ip or host):
            tls_targets.append(
                {
                    "host": ip or host,
                    "port": int(probes.get("tls_port") or d.get("tls_port") or 443),
                    "sni": probes.get("sni") or d.get("sni") or (host if host != ip else None),
                    "device": name,
                    "criticality": d.get("criticality") or "medium",
                    "data_longevity": d.get("data_longevity") or "medium",
                    "role": role,
                    **device_conn_meta,
                }
            )
        if do_ssh and (ip or host):
            ssh_targets.append(
                {
                    "host": ip or host,
                    "port": int(probes.get("ssh_port") or d.get("ssh_port") or 22),
                    "device": name,
                    "criticality": d.get("criticality") or "medium",
                    "role": role,
                    **device_conn_meta,
                }
            )
        if probes.get("ike") is True and (ip or host):
            ike_targets.append({"host": ip or host, "device": name, "role": role,
                                "criticality": d.get("criticality") or "medium"})
        vendor = str(d.get("vendor") or "").strip().lower()
        if vendor:
            vendors.append(
                {
                    "name": vendor,
                    "host": ip or host,
                    "product": d.get("product") or "",
                    "version": d.get("version") or "",
                    "ssh_port": int(probes.get("ssh_port") or d.get("ssh_port") or 22),
                    "port": int(probes.get("tls_port") or d.get("tls_port") or 443),
                    "device": name,
                    "criticality": d.get("criticality") or "medium",
                    "role": role,
                    "notes": d.get("notes") or "",
                    **_probe_settings(d),
                }
            )
        device_index[name] = d
        if ip:
            device_index[ip] = d
        if d.get("hostname"):
            device_index[str(d["hostname"])] = d

    profile["tls_targets"] = _dedupe_targets(tls_targets, ("host", "port", "sni"))
    profile["ssh_targets"] = _dedupe_targets(ssh_targets, ("host", "port"))
    profile["ike_targets"] = _dedupe_targets(ike_targets, ("host",))
    vendors = _dedupe_targets(vendors, ("name", "host", "product"))
    # Merge LATICE status onto device-derived vendors; keep status-only vendor rows
    seen_names: set[str] = set()
    for v in vendors:
        if not isinstance(v, dict):
            continue
        key = str(v.get("name") or "").strip().lower()
        seen_names.add(key)
        if key in latice_by_name:
            v.update(latice_by_name[key])
        else:
            v.setdefault("latice_status", "not_sent")
    for v in explicit_vendors:
        key = str(v.get("name") or "").strip().lower()
        if key and key not in seen_names:
            row = {
                "name": key,
                "host": v.get("host") or "",
                "product": v.get("product") or "",
                "version": v.get("version") or "",
                "latice_status": v.get("latice_status") or "not_sent",
                "latice_notes": v.get("latice_notes") or "",
            }
            if v.get("latice_updated_at"):
                row["latice_updated_at"] = v["latice_updated_at"]
            row.update(_probe_settings(v))
            vendors.append(row)
            seen_names.add(key)
    profile["vendors"] = vendors
    profile["_device_index"] = device_index
    profile["_devices"] = devices

    reporting = profile.get("reporting") or {}
    if reporting.get("output_dir") and not profile.get("output_dir"):
        profile["output_dir"] = reporting["output_dir"]
    return profile


def _device_connection_meta(d: dict[str, Any]) -> dict[str, Any]:
    """Collection / remote fields propagated onto derived probe targets."""
    out: dict[str, Any] = {}
    probes = d.get("probes") or {}
    # Device-level via_jump preferred; also accept probes.via_jump (bool or bastion hint)
    pj = probes.get("via_jump")
    if pj is True:
        out["via_jump"] = True
    elif isinstance(pj, str) and pj.strip() and "via_jump" not in out:
        out["via_jump"] = pj.strip()
    depth = probes.get("depth") or d.get("probe_depth")
    if depth in ("standard", "deep"):
        out["probe_depth"] = depth
        out["depth"] = depth
    for key in ("collection", "via_jump", "credential_env", "username"):
        val = d.get(key)
        if val is not None and str(val).strip() != "":
            out[key] = val
    plat = d.get("platform") or d.get("os")
    if plat is not None and str(plat).strip() != "":
        out["platform"] = plat
        out["os"] = plat
    return out


def _dedupe_targets(items: list[Any], keys: tuple[str, ...]) -> list[Any]:
    seen: set[str] = set()
    out: list[Any] = []
    for it in items:
        if not isinstance(it, dict):
            out.append(it)
            continue
        sig = "|".join(str(it.get(k) or "") for k in keys)
        if sig in seen:
            continue
        seen.add(sig)
        out.append(it)
    return out


def _looks_like_ip(value: str) -> bool:
    s = (value or "").strip()
    if not s:
        return False
    # IPv4
    parts = s.split(".")
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return True
    # rough IPv6
    if ":" in s and all(c in "0123456789abcdefABCDEF:" for c in s):
        return True
    return False


def device_meta_for_host(profile: dict[str, Any], host: str) -> dict[str, Any]:
    """Resolve device metadata for a finding host.

    Matching rules (safe for RAG attribution):
    - exact key match
    - case-insensitive exact match (Windows COMPUTERNAME vs profile hostname)
    - short hostname vs FQDN (``dc01`` ↔ ``dc01.acme.example``)
    - never substring-match IPs (``10.0.0.1`` must not match ``10.0.0.10``)
    """
    host = (host or "").strip()
    if not host:
        return {}
    idx = profile.get("_device_index") or {}
    if host in idx:
        return idx[host]
    lower_map = {str(k).lower(): v for k, v in idx.items()}
    if host.lower() in lower_map:
        return lower_map[host.lower()]
    if _looks_like_ip(host):
        return {}
    host_l = host.lower()
    host_short = host_l.split(".")[0]
    candidates: list[dict[str, Any]] = []
    for k, v in idx.items():
        key = str(k)
        if _looks_like_ip(key):
            continue
        key_l = key.lower()
        hostname = str(v.get("hostname") or "").lower()
        # Only treat hostname/FQDN index keys as short-label candidates — not bare device names
        is_hostname_key = (
            ("." in key_l)
            or (hostname and key_l == hostname)
            or (hostname and key_l == hostname.split(".")[0])
        )
        if not is_hostname_key:
            continue
        if host_l == key_l:
            candidates.append(v)
            continue
        # Short ↔ FQDN only when exactly one side is a single DNS label
        # (prevents api.other.com matching api.customer.com via shared left label)
        host_single = "." not in host_l
        key_single = "." not in key_l
        if host_single != key_single and host_l.split(".")[0] == key_l.split(".")[0]:
            candidates.append(v)
    unique: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for meta in candidates:
        sig = (meta.get("name"), meta.get("ip"), meta.get("hostname"))
        if sig in seen:
            continue
        seen.add(sig)
        unique.append(meta)
    if len(unique) == 1:
        return unique[0]
    return {}


RAG_GREEN = "Green"
RAG_AMBER = "Amber"
RAG_RED = "Red"


def compute_readiness(
    findings: list[dict[str, Any]],
    profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Executive Green / Amber / Red Cryptographic & Quantum Readiness."""
    profile = profile or {}
    reporting = profile.get("reporting") or {}
    red_if_high = reporting.get("red_if_high_criticality_remove", True)
    amber_if_remove = reporting.get("amber_if_any_remove", True)

    removes = [f for f in findings if f.get("posture") == "remove"]
    # Unsupported that still require removal — exclude interim-only vendor notes (e.g. Acronis)
    unsupported_remove = [
        f
        for f in findings
        if f.get("unsupported_equipment") and f.get("posture") == "remove"
    ]
    unsupported_any = [f for f in findings if f.get("unsupported_equipment")]
    interim = [f for f in findings if f.get("posture") == "interim_cnsa1"]
    pq_ok = [
        f
        for f in findings
        if f.get("posture") in {"pq_hybrid", "target_cnsa2", "ok_symmetric"}
    ]
    unknown = [f for f in findings if f.get("posture") == "unknown"]

    high_remove = []
    for f in removes + unsupported_remove:
        crit = str(
            f.get("criticality")
            or (f.get("evidence") or {}).get("criticality")
            or device_meta_for_host(profile, str(f.get("host") or "")).get("criticality")
            or "medium"
        ).lower()
        if crit == "high":
            high_remove.append(f)

    if red_if_high and high_remove:
        rag = RAG_RED
        summary = (
            "Red — high-criticality systems use flagged/weak cryptography or unsupported "
            "equipment that cannot meet modern / post-quantum standards without urgent action."
        )
    elif removes or unsupported_remove:
        if amber_if_remove:
            rag = RAG_AMBER
            summary = (
                "Amber — cryptographic weaknesses or unsupported platforms were found. "
                "Migration should be prioritized; risk is elevated for harvest-now-decrypt-later."
            )
        else:
            rag = RAG_AMBER
            summary = "Amber — remediation required before a Green posture can be claimed."
    elif interim and not pq_ok:
        rag = RAG_AMBER
        summary = (
            "Amber — environment relies on CNSA 1.0 interim classical crypto without observed "
            "post-quantum hybrids. Acceptable short-term; accelerate ML-KEM/ML-DSA adoption."
        )
    elif interim:
        rag = RAG_AMBER
        summary = (
            "Amber — mix of interim classical (CNSA 1.0) and some stronger controls. "
            "Continue PQC rollout to reach Green."
        )
    elif pq_ok and not removes:
        rag = RAG_GREEN
        summary = (
            "Green — no critical remove findings; observed cryptography aligns with approved "
            "symmetric and/or post-quantum / hybrid controls for assessed assets."
        )
    else:
        rag = RAG_AMBER
        summary = (
            "Amber — incomplete classification (many unknowns). Expand inventory coverage "
            "before declaring readiness."
        )

    # Domain scores for executive dashboard. x509_chain and ike are the surfaces
    # collectors actually emit for PKI and VPN.
    domains = {
        key: _domain_rag(findings, surfaces=surfaces, roles=roles)
        for key, (surfaces, roles) in _DOMAIN_SPEC.items()
    }

    return {
        "rag": rag,
        "summary": summary,
        "counts": {
            "total": len(findings),
            "remove": len(removes),
            "unsupported": len(unsupported_any),
            "unsupported_remove": len(unsupported_remove),
            "interim_cnsa1": len(interim),
            "pq_or_ok": len(pq_ok),
            "unknown": len(unknown),
            "high_criticality_remove": len(high_remove),
        },
        "domains": domains,
        "customer": profile.get("customer") or {},
        "device_count": len(profile.get("_devices") or profile.get("devices") or []),
    }


_DOMAIN_SPEC: dict[str, tuple[set[str], tuple[str, ...]]] = {
    "certificates_pki": ({"cert", "x509_chain"}, ()),
    "tls_web_services": ({"tls"}, ()),
    "ssh_remote_access": ({"ssh"}, ()),
    "vpn_firewall_network": ({"vendor", "config", "ike"}, ("firewall", "vpn", "wifi")),
    "endpoints_servers": ({"host", "lib"}, ()),
    "backup_identity_cloud": ({"cloud", "vendor"}, ()),
}


def domain_has_findings(findings: list[dict[str, Any]], key: str) -> bool:
    """True when this readiness domain has at least one finding."""
    surfaces, roles = _DOMAIN_SPEC.get(key, (set(), ()))
    return bool(_domain_subset(findings, surfaces, roles))


def _domain_subset(
    findings: list[dict[str, Any]],
    surfaces: set[str],
    roles: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    subset = []
    for f in findings:
        if f.get("surface") in surfaces:
            subset.append(f)
            continue
        role = str((f.get("evidence") or {}).get("role") or f.get("role") or "").lower()
        if roles and any(r in role for r in roles):
            subset.append(f)
    return subset


def _domain_rag(
    findings: list[dict[str, Any]],
    surfaces: set[str],
    roles: tuple[str, ...] = (),
) -> str:
    subset = _domain_subset(findings, surfaces, roles)
    if not subset:
        return RAG_AMBER  # no evidence = incomplete
    if any(
        f.get("posture") == "remove"
        or (f.get("unsupported_equipment") and f.get("posture") == "remove")
        for f in subset
    ):
        return RAG_RED
    if any(f.get("posture") == "interim_cnsa1" for f in subset):
        return RAG_AMBER
    if any(f.get("posture") in {"pq_hybrid", "target_cnsa2", "ok_symmetric"} for f in subset):
        return RAG_GREEN
    return RAG_AMBER
