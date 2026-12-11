"""Segment isolation guidance for residual classical paths (advisory only — nothing is pushed).

A weakness gets an isolation recommendation when it sits on a network path and cannot be fixed
soon: no vendor PQC roadmap (UniFi), legacy hardware (Sophos XG/SG), WireGuard peers without a
PresharedKey, legacy embedded SSH, or equipment past end of support. POA&M items for these default
to the ``isolate`` mitigation on creation; operators can change it.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

NETWORK_SURFACES = frozenset({"tls", "ssh", "vpn", "ike", "ipsec", "wireguard", "vendor", "config", "network"})
WEAK = frozenset({"remove", "interim_cnsa1"})

CONTROLS: dict[str, list[str]] = {
    "unifi_no_pqc": [
        "Dual-home sensitive site-to-site traffic over a PQ-capable firewall (hybrid IKEv2 / RFC 8784 PPK) "
        "instead of the UniFi tunnel.",
        "Enable a WireGuard PresharedKey on every UniFi peer that supports it.",
        "Restrict UniFi management to an admin VLAN reachable only from a jump host.",
    ],
    "sophos_legacy": [
        "Keep the classical XG/SG IPsec/SSL VPN on a dedicated segment and limit reachable subnets to "
        "non-sensitive zones until the XGS + SFOS 22 MR2 migration.",
        "Do not route long-life (HNDL) data through the XG/SG tunnels; carry it over a PQ-capable path.",
    ],
    "wireguard_no_psk": [
        "Add a per-peer PresharedKey (symmetric PQ hardening) to each listed peer.",
        "Until then, narrow AllowedIPs so the tunnel only reaches non-sensitive subnets.",
    ],
    "legacy_ssh": [
        "Restrict SSH management to an out-of-band / management VLAN behind a jump host.",
        "Deny SSH from user and server segments with an ACL; log all management sessions.",
    ],
    "past_eos": [
        "Place the device in a legacy/quarantine segment with deny-by-default ACLs; allow only required flows.",
        "Ensure no long-life data transits the device; plan replacement against the POA&M target date.",
    ],
}


def _today() -> date:
    return datetime.now(timezone.utc).date()


def isolation_reason(f: dict[str, Any], today: date | None = None) -> str | None:
    """Reason code when a weak network-path finding should be isolated, else None."""
    if str(f.get("surface") or "") not in NETWORK_SURFACES or str(f.get("posture") or "") not in WEAK:
        return None
    ue = f.get("unsupported_equipment") or {}
    ids = {str(i) for i in (ue.get("matched_ids") or [ue.get("id")]) if i}
    algs = {str(a).lower() for a in f.get("algorithms") or []}
    vendor = str((f.get("vendor_roadmap") or {}).get("vendor") or f.get("vendor_name") or "").lower()
    if ids & {"sophos_xg_sg", "sophos_legacy_rot"}:
        return "sophos_legacy"
    if vendor in {"unifi", "ubiquiti"} or ids & {"unifi_no_pq", "unifi_rot_no_pqc"}:
        return "unifi_no_pqc"
    if "presharedkey_missing" in algs or ((f.get("evidence") or {}).get("peers_without_psk") or 0) > 0:
        return "wireguard_no_psk"
    if "dropbear_legacy" in ids:
        return "legacy_ssh"
    eos = str(ue.get("eos") or "")
    try:
        if eos and date.fromisoformat(eos) < (today or _today()):
            return "past_eos"
    except ValueError:
        pass
    return None


def _device(profile: dict[str, Any], f: dict[str, Any]) -> dict[str, Any]:
    index = profile.get("_device_index") or {}
    for key in (f.get("device_name"), f.get("host_id"), f.get("host")):
        if key and key in index:
            return index[key]
    for d in profile.get("devices") or []:
        if isinstance(d, dict) and str(f.get("host_id") or f.get("host") or "") in {
            str(d.get("name") or ""), str(d.get("ip") or ""), str(d.get("hostname") or "")
        }:
            return d
    return {}


def isolation_rows(
    findings: list[dict[str, Any]], profile: dict[str, Any], today: date | None = None
) -> list[dict[str, Any]]:
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        reason = isolation_reason(f, today)
        if not reason:
            continue
        dev = _device(profile, f)
        host = str(f.get("host_id") or f.get("host") or "")
        name = str(f.get("device_name") or dev.get("name") or host)
        key = (name, reason)
        row = rows.setdefault(
            key,
            {
                "device": name,
                "host": host,
                "segment": str(dev.get("segment") or dev.get("zone") or (f.get("evidence") or {}).get("segment") or ""),
                "reason": reason,
                "surfaces": set(),
                "eos": str((f.get("unsupported_equipment") or {}).get("eos") or ""),
            },
        )
        row["surfaces"].add(str(f.get("surface") or ""))
    out = []
    for r in rows.values():
        out.append({**r, "surfaces": sorted(r["surfaces"])})
    return sorted(out, key=lambda r: (r["segment"] or "~", r["device"], r["reason"]))


_REASON_TEXT = {
    "unifi_no_pqc": "UniFi / Ubiquiti — no vendor PQC roadmap",
    "sophos_legacy": "Sophos XG/SG — classical VPN on end-of-life hardware",
    "wireguard_no_psk": "WireGuard peers without PresharedKey",
    "legacy_ssh": "Legacy embedded SSH stack",
    "past_eos": "Past vendor end of support",
}


def export_isolation(findings: list[dict[str, Any]], profile: dict[str, Any], out_dir: Path) -> list[Path]:
    rows = isolation_rows(findings, profile)
    profile["_isolation_meta"] = {"rows": rows, "index": "isolation/ISOLATION.md"} if rows else {}
    if not rows:
        (out_dir / "isolation" / "ISOLATION.md").unlink(missing_ok=True)
        return []
    d = out_dir / "isolation"
    d.mkdir(parents=True, exist_ok=True)
    path = d / "ISOLATION.md"
    path.write_text("\n".join(["# Segment isolation guidance", *_body(rows)]) + "\n", encoding="utf-8")
    return [path]


def _body(rows: list[dict[str, Any]]) -> list[str]:
    lines = [
        "",
        "Advisory only — PQDisco never changes firewall or network configuration. Apply through the "
        "customer's change process; matching POA&M items default to the `isolate` mitigation.",
    ]
    by_seg: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_seg[r["segment"] or "(no segment recorded)"].append(r)
    for seg, items in by_seg.items():
        lines.extend(["", f"### Segment: {seg}", ""])
        if not seg.startswith("("):
            lines.append(
                f"- Restrict paths from `{seg}` to sensitive zones to the minimum required flows; "
                "deny-by-default between this segment and HNDL data stores."
            )
        else:
            lines.append("- Record `segment` / `zone` on these devices in the profile to target path restrictions.")
        for r in items:
            eos = f", EOS {r['eos']}" if r.get("eos") else ""
            lines.append(f"- **{r['device']}** ({', '.join(r['surfaces'])}{eos}): {_REASON_TEXT.get(r['reason'], r['reason'])}")
    used = sorted({r["reason"] for r in rows})
    lines.extend(["", "### Compensating controls", ""])
    for reason in used:
        lines.append(f"**{_REASON_TEXT.get(reason, reason)}**")
        lines.append("")
        lines.extend(f"- {c}" for c in CONTROLS.get(reason, []))
        lines.append("")
    return lines


def markdown_isolation_section(profile: dict[str, Any]) -> str:
    meta = profile.get("_isolation_meta") or {}
    if not meta.get("rows"):
        return ""
    return "\n".join(["", "## Segment isolation guidance", *_body(meta["rows"])]) + "\n"


def html_isolation_section(profile: dict[str, Any], *, escape) -> str:
    meta = profile.get("_isolation_meta") or {}
    rows = meta.get("rows") or []
    if not rows:
        return ""
    parts = [
        "<h2 id='isolation'>Segment isolation guidance</h2>",
        "<p>Advisory only — PQDisco never changes firewall or network configuration. Matching POA&amp;M "
        "items default to the <code>isolate</code> mitigation.</p>",
        "<table><thead><tr><th>Segment</th><th>Device</th><th>Surfaces</th><th>Why</th><th>EOS</th></tr></thead><tbody>",
    ]
    for r in rows:
        parts.append(
            f"<tr><td>{escape(r['segment'] or '—')}</td><td>{escape(r['device'])}</td>"
            f"<td>{escape(', '.join(r['surfaces']))}</td><td>{escape(_REASON_TEXT.get(r['reason'], r['reason']))}</td>"
            f"<td>{escape(r.get('eos') or '')}</td></tr>"
        )
    parts.append("</tbody></table><h3>Compensating controls</h3>")
    for reason in sorted({r["reason"] for r in rows}):
        parts.append(f"<p><b>{escape(_REASON_TEXT.get(reason, reason))}</b></p><ul>")
        parts.extend(f"<li>{escape(c)}</li>" for c in CONTROLS.get(reason, []))
        parts.append("</ul>")
    return "".join(parts)
