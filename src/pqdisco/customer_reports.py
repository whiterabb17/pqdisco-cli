"""Customer-facing executive RAG report and technician mitigation/migration pack."""

from __future__ import annotations

import html
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pqdisco import plugins
from pqdisco.plugins import ReportSection
from pqdisco.profile import (
    RAG_AMBER,
    RAG_GREEN,
    RAG_RED,
    compute_readiness,
    device_meta_for_host,
    domain_has_findings,
)
from pqdisco.export_report import render_inventory_fragment
from pqdisco.report_shell import TocItem, render_report_shell

EXECUTIVE = "executive"
TECHNICIAN = "technician"


def _h(value: Any) -> str:
    """HTML-escape dynamic report fields."""
    return html.escape("" if value is None else str(value), quote=True)


def _builtin_sections() -> list[ReportSection]:
    from pqdisco.config_exports import html_config_section, markdown_config_section
    from pqdisco.isolation import html_isolation_section, markdown_isolation_section

    return [
        ReportSection(
            id="config-exports",
            label="Config strengthening exports",
            order=0,
            markdown=lambda p, _d: markdown_config_section(p),
            html=lambda p, esc, _d: html_config_section(p, escape=esc),
            executive=False,
        ),
        ReportSection(
            id="isolation",
            label="Segment isolation guidance",
            order=30,
            markdown=lambda p, _d: markdown_isolation_section(p),
            html=lambda p, esc, _d: html_isolation_section(p, escape=esc),
            executive=False,
        ),
    ]


def report_sections(audience: str) -> list[ReportSection]:
    """Built-in plus plugin sections for ``audience`` (``executive`` / ``technician``), in order."""
    sections = sorted(_builtin_sections() + plugins.report_sections(), key=lambda s: (s.order, s.id))
    if audience == EXECUTIVE:
        return [s for s in sections if s.executive]
    return [s for s in sections if s.technician]


def _sections_markdown(profile: dict[str, Any], audience: str) -> list[str]:
    detail = audience != EXECUTIVE
    return [s.markdown(profile, detail).rstrip() for s in report_sections(audience)]


def _sections_html(profile: dict[str, Any], audience: str) -> list[str]:
    detail = audience != EXECUTIVE
    return [s.html(profile, _h, detail) for s in report_sections(audience)]


def enrich_findings_with_profile(
    findings: list[dict[str, Any]], profile: dict[str, Any]
) -> list[dict[str, Any]]:
    out = []
    for f in findings:
        meta = device_meta_for_host(profile, str(f.get("host") or ""))
        nf = dict(f)
        if meta:
            nf.setdefault("criticality", meta.get("criticality") or "medium")
            nf.setdefault("device_name", meta.get("name"))
            nf.setdefault("role", meta.get("role"))
            nf.setdefault("data_longevity", meta.get("data_longevity"))
            ev = dict(nf.get("evidence") or {})
            ev.setdefault("criticality", meta.get("criticality"))
            ev.setdefault("device", meta.get("name"))
            ev.setdefault("role", meta.get("role"))
            nf["evidence"] = ev
        out.append(nf)
    return out


def render_executive_report(
    findings: list[dict[str, Any]],
    profile: dict[str, Any],
    readiness: dict[str, Any],
) -> str:
    customer = readiness.get("customer") or profile.get("customer") or {}
    name = customer.get("name") or profile.get("organization") or profile.get("profile_name") or "Customer"
    date = customer.get("assessment_date") or datetime.now(timezone.utc).date().isoformat()
    rag = readiness["rag"]
    counts = readiness["counts"]
    domains = readiness["domains"]

    rag_blurb = {
        RAG_GREEN: "Ready for continued operations with monitored PQC adoption.",
        RAG_AMBER: "Conditional readiness — remediation plan required.",
        RAG_RED: "Not ready — urgent cryptographic risk on critical systems.",
    }.get(rag, "")

    lines = [
        f"# Cryptographic & Quantum Readiness Report",
        "",
        f"**Customer:** {name}  ",
        f"**Engagement:** {customer.get('engagement') or 'Cryptographic readiness assessment'}  ",
        f"**Assessment date:** {date}  ",
        f"**Prepared by:** {customer.get('prepared_by') or 'Assessment team'}  ",
        f"**Classification:** {customer.get('confidentiality') or 'Confidential'}",
        "",
        "## Overall rating",
        "",
        f"# {rag}",
        "",
        f"{rag_blurb}",
        "",
        readiness.get("summary") or "",
        "",
        "## What this rating means",
        "",
        "| Rating | Meaning |",
        "|--------|---------|",
        "| **Green** | No critical weaknesses on assessed assets; PQ/hybrid or approved controls observed where expected. |",
        "| **Amber** | Weaknesses or interim-only classical crypto; plan and execute migration within agreed timelines. |",
        "| **Red** | High-criticality systems are exposed (weak crypto or unsupported gear). Treat as priority risk. |",
        "",
        "## Scorecard by domain",
        "",
        "| Domain | Status |",
        "|--------|--------|",
    ]
    labels = {
        "certificates_pki": "Certificates & PKI",
        "tls_web_services": "TLS / web services",
        "ssh_remote_access": "SSH / remote admin",
        "vpn_firewall_network": "VPN, firewall & network gear",
        "endpoints_servers": "Endpoints & servers",
        "backup_identity_cloud": "Backup, identity & cloud",
    }
    for key, label in labels.items():
        lines.append(f"| {label} | **{_domain_status(findings, key, domains)}** |")

    lines.extend(
        [
            "",
            "## Snapshot",
            "",
            f"- Devices in customer profile: **{readiness.get('device_count', 0)}**",
            f"- Evidence items assessed: **{counts.get('total', 0)}**",
            f"- Require removal / replacement: **{counts.get('remove', 0)}**",
            f"- Unsupported / incapable platforms: **{counts.get('unsupported', 0)}**",
            f"- High-criticality remove findings: **{counts.get('high_criticality_remove', 0)}**",
            f"- Interim CNSA 1.0 (stopgap): **{counts.get('interim_cnsa1', 0)}**",
            f"- PQ hybrid / target / approved symmetric: **{counts.get('pq_or_ok', 0)}**",
            "",
            "## Business impact (plain language)",
            "",
        ]
    )
    for para in _impact_paragraphs(findings):
        lines.append(para)
        lines.append("")
    lines.extend(
        [
            "## Priority outcomes for leadership",
            "",
        ]
    )

    # Top 5 executive actions
    actions = _executive_actions(findings, profile)
    if not actions:
        lines.append("1. Maintain inventory cadence and continue vendor PQC roadmaps.")
    else:
        for i, a in enumerate(actions[:7], 1):
            lines.append(f"{i}. {a}")

    lines.extend(
        [
            "",
            "## Recommended next steps (30 / 90 / 180 days)",
            "",
        ]
    )
    for phase, steps in _roadmap_phases(findings, profile):
        lines.append(f"### {phase}")
        lines.append("")
        for step in steps:
            lines.append(f"- {step}")
        lines.append("")
    lines.extend(_sections_markdown(profile, EXECUTIVE))
    lines.extend(
        [
            "",
            "## Scope note",
            "",
            f"This executive summary covers **{readiness.get('device_count', 0)}** profiled customer assets "
            "and evidence collected during the engagement. It is not a guarantee of absolute security. "
            "Detailed technical remediation is in the companion **Technician Mitigation & Migration** report.",
            "",
            "---",
            "",
            "_Generated by pqdisco — Cryptographic & Quantum Readiness_",
            "",
        ]
    )
    return "\n".join(lines)


def _device_label(f: dict[str, Any]) -> str:
    return str(f.get("device_name") or f.get("host") or "unknown")


def _domain_status(findings: list[dict[str, Any]], key: str, domains: dict[str, Any]) -> str:
    if not domain_has_findings(findings, key):
        return "Not assessed"
    return str(domains.get(key) or RAG_AMBER)


def _algorithm_blob(f: dict[str, Any]) -> str:
    return " ".join(str(a) for a in (f.get("algorithms") or [])).lower()


def _offers_legacy_tls(f: dict[str, Any]) -> bool:
    blob = _algorithm_blob(f)
    return any(tok in blob for tok in ("tlsv1.0", "tls 1.0", "tlsv1.1", "tls 1.1", "sslv3"))


def _profile_blob(profile: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in ("organization", "profile_name"):
        if profile.get(key):
            parts.append(str(profile.get(key)))
    for d in profile.get("_devices") or profile.get("devices") or []:
        if isinstance(d, dict):
            parts.extend(str(d.get(k) or "") for k in ("vendor", "product", "role", "name"))
    for v in profile.get("vendors") or []:
        if isinstance(v, dict):
            parts.append(str(v.get("name") or v.get("vendor") or ""))
        else:
            parts.append(str(v))
    return " ".join(parts).lower()


def _impact_paragraphs(findings: list[dict[str, Any]]) -> list[str]:
    paras: list[str] = []
    if any(f.get("surface") in {"tls", "ike"} and f.get("posture") == "remove" for f in findings):
        paras.append(
            "Classical key establishment on assessed TLS or IKE endpoints can be recorded now and decrypted later "
            "(harvest now, decrypt later)."
        )
    if any(f.get("surface") in {"cert", "x509_chain"} and f.get("posture") == "remove" for f in findings):
        paras.append(
            "Certificate anchors below the RSA-3072 or P-384 interim floor are still in trust. "
            "Re-key those chains before relying on them for long-lived data."
        )
    if any(f.get("surface") == "ssh" and f.get("posture") == "unknown" for f in findings):
        paras.append(
            "Some SSH targets did not yield an authenticated inventory. Those hosts stay unclassified until collection succeeds."
        )
    if not paras:
        paras.append(
            "No remove findings were recorded on the assessed assets. Keep the inventory cadence and re-score after the next collection."
        )
    return paras


def _roadmap_phases(
    findings: list[dict[str, Any]], profile: dict[str, Any]
) -> list[tuple[str, list[str]]]:
    now = ["Assign an owner for each remove finding and fund the work."]
    if any(_offers_legacy_tls(f) for f in findings):
        now.append("Disable TLS 1.0 and TLS 1.1 on the hosts that offered them.")
    if any(f.get("surface") == "tls" and f.get("posture") == "remove" for f in findings):
        now.append(
            "Remediate the TLS remove findings: TLS 1.2 or 1.3 on those listeners, and hybrid post-quantum key exchange where the stack already supports it."
        )
    if any(f.get("surface") in {"cert", "x509_chain"} and f.get("posture") == "remove" for f in findings):
        now.append("Stop renewing certificates from the weak anchors named in this report and open the re-key plan.")
    if any(f.get("surface") == "ike" and f.get("posture") == "remove" for f in findings):
        now.append("Replace the deprecated IKE groups and integrity algorithms listed in the backlog.")
    if any(f.get("surface") == "ssh" and f.get("posture") == "unknown" for f in findings):
        now.append("Re-collect SSH on the probes that failed, then rescore those hosts.")

    mid: list[str] = []
    if any(f.get("surface") in {"cert", "x509_chain"} for f in findings):
        mid.append("Re-issue leaves from an RSA-3072 or P-384 interim CA. Date an ML-DSA path.")
    vendors = sorted(
        {
            str(d.get("vendor")).strip()
            for d in (profile.get("_devices") or profile.get("devices") or [])
            if isinstance(d, dict) and str(d.get("vendor") or "").strip()
        }
    )
    if vendors:
        mid.append("Request a written post-quantum roadmap from " + ", ".join(vendors) + ".")
    if not mid:
        mid.append("Record an owner and a date on every open remediation item in the technical report.")

    later = ["Re-run discovery on this profile and compare the rating with this report."]
    if any(f.get("posture") == "pq_hybrid" for f in findings):
        later.insert(
            0,
            "Keep hybrid post-quantum key exchange where it is already offered, and disable weak algorithms offered beside it.",
        )
    return [("0-30 days", now), ("30-90 days", mid), ("90-180 days", later)]


def _validation_items(findings: list[dict[str, Any]]) -> list[str]:
    surfaces = {str(f.get("surface") or "") for f in findings}
    items: list[str] = []
    if "tls" in surfaces:
        if any(_offers_legacy_tls(f) for f in findings):
            items.append("TLS 1.0 and TLS 1.1 are disabled on the hosts that offered them.")
        items.append("Profiled TLS listeners were re-probed and each remove finding is closed or formally accepted.")
    if "x509_chain" in surfaces or "cert" in surfaces:
        items.append("Re-issued certificates meet the RSA-3072 or P-384 interim floor, or an ML-DSA date is on the plan.")
    if "ike" in surfaces:
        items.append("IKE proposals no longer include the deprecated groups named in the backlog.")
    if "ssh" in surfaces:
        items.append("Failed SSH probes have fresh evidence, and weak algorithms still offered are disabled or documented.")
    items.append("This profile was re-run and the rating was compared with this report.")
    return items


def _executive_actions(findings: list[dict[str, Any]], profile: dict[str, Any]) -> list[str]:
    actions: list[str] = []
    seen: set[str] = set()
    for f in findings:
        if f.get("posture") != "remove" and not f.get("unsupported_equipment"):
            continue
        crit = str(f.get("criticality") or "medium").lower()
        if crit != "high" and len(actions) >= 3:
            continue
        msg = f.get("next_action") or f.get("reason") or ""
        ue = f.get("unsupported_equipment") or {}
        if ue.get("upgrade") and not f.get("next_action"):
            msg = ue["upgrade"]
        host = _device_label(f)
        key = f"{host}|{msg}"
        if not msg or key in seen:
            continue
        seen.add(key)
        actions.append(f"**{host}**: {msg}")
    return actions


def render_technician_report(
    findings: list[dict[str, Any]],
    profile: dict[str, Any],
    readiness: dict[str, Any],
) -> str:
    customer = readiness.get("customer") or profile.get("customer") or {}
    name = customer.get("name") or profile.get("profile_name") or "Customer"
    devices = profile.get("_devices") or profile.get("devices") or []

    lines = [
        f"# Technician Mitigation & Migration Pack — {name}",
        "",
        f"Executive rating: **{readiness.get('rag')}** — see `executive_readiness.md`.",
    ]
    from pqdisco.run_manifest import summarize_run_manifest

    manifest_block = summarize_run_manifest(findings, readiness)
    if manifest_block:
        lines.extend(
            [
                "",
                "## Engagement run manifest (summary)",
                "",
                manifest_block,
            ]
        )
    lines.extend(
        [
            "",
            "## How to use this pack",
            "",
            "1. Work **Red / remove** items on **high** criticality devices first.",
            "2. Each row includes mitigation (now) and migration (target state).",
            "3. Re-run `pqdisco all --profile <customer_profile.yaml>` after changes.",
            "",
            "## Customer asset inventory",
            "",
            "| Device | IP / Host | Role | Vendor | Criticality | Longevity |",
            "|--------|-----------|------|--------|-------------|-----------|",
        ]
    )
    for d in devices:
        if not isinstance(d, dict):
            continue
        lines.append(
            f"| {d.get('name')} | {d.get('ip') or ''} / {d.get('hostname') or ''} | "
            f"{d.get('role')} | {d.get('vendor')} {d.get('product') or ''} | "
            f"{d.get('criticality')} | {d.get('data_longevity')} |"
        )

    # Mitigation table
    lines.extend(
        [
            "",
            "## Mitigation & migration backlog",
            "",
            "| Priority | Device / Host | Surface | Issue | Mitigate now | Migrate to |",
            "|----------|---------------|---------|-------|--------------|------------|",
        ]
    )

    def sort_key(f: dict[str, Any]) -> tuple:
        crit = str(f.get("criticality") or "medium").lower()
        crit_i = {"high": 0, "medium": 1, "low": 2}.get(crit, 1)
        post = str(f.get("posture") or "unknown")
        post_i = {"remove": 0, "interim_cnsa1": 1, "unknown": 2}.get(post, 3)
        return (crit_i, post_i, str(f.get("host")))

    actionable = [
        f
        for f in findings
        if f.get("posture") in {"remove", "interim_cnsa1", "unknown"} or f.get("unsupported_equipment")
    ]
    actionable.sort(key=sort_key)

    for f in actionable[:250]:
        crit = str(f.get("criticality") or "medium")
        host = f.get("device_name") or f.get("host")
        algs = ", ".join(f.get("algorithms") or [])[:80]
        issue = f.get("reason") or algs
        ue = f.get("unsupported_equipment") or {}
        migrate = ue.get("upgrade") or f.get("next_action") or "Move to CNSA 2.0 / NIST PQC (ML-KEM / ML-DSA)"
        mitigate = _mitigate_now(f)
        lines.append(
            f"| {crit} | {host} | {f.get('surface')} | {issue} | {mitigate} | {migrate} |"
        )

    # Playbooks by role
    lines.extend(["", "## Playbooks by technology", ""])
    playbooks = _playbooks_by_role(findings, profile)
    for role, steps in playbooks.items():
        lines.append(f"### {role}")
        lines.append("")
        for s in steps:
            lines.append(f"- {s}")
        lines.append("")

    lines.extend(_sections_markdown(profile, TECHNICIAN))

    # Device evidence map
    lines.extend(["", "## Evidence index (by device)", ""])
    by_dev: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        key = str(f.get("device_name") or f.get("host") or "unknown")
        by_dev[key].append(f)
    for dev, items in sorted(by_dev.items()):
        posts = defaultdict(int)
        for f in items:
            posts[str(f.get("posture") or "unknown")] += 1
        post_s = ", ".join(f"{k}={v}" for k, v in sorted(posts.items()))
        lines.append(f"- **{dev}**: {len(items)} findings ({post_s})")

    lines.extend(
        [
            "",
            "## Validation checklist",
            "",
        ]
    )
    for item in _validation_items(findings):
        lines.append(f"- [ ] {item}")
    lines.extend(
        [
            "",
            "## References",
            "",
            "- NSA CSA: Immediate Actions to Push Toward Post-Quantum (PP-26-4956)",
            "- CNSA 2.0 / CNSSP 15; NIST FIPS 203/204/205",
            "- `rules/cnsa_algorithms.yaml`, `rules/unsupported_equipment.yaml`, `rules/vendor_roadmaps.yaml`",
            "",
        ]
    )
    return "\n".join(lines)


def _mitigate_now(f: dict[str, Any]) -> str:
    surface = str(f.get("surface") or "")
    algs = " ".join(str(a) for a in (f.get("algorithms") or [])).lower()
    if f.get("unsupported_equipment"):
        return "Isolate / monitor; open a hardware/software refresh remediation item; avoid new long-lived tunnels on this platform"
    if "tlsv1.0" in algs or "tlsv1.1" in algs:
        return "Disable TLS 1.0/1.1 on VIP/listener immediately"
    if surface == "cert":
        return "Plan reissue; prefer dual-chain if needed; do not renew weak certs as-is"
    if surface == "ssh":
        return "Prefer modern host keys; upgrade OpenSSH; enable WarnWeakCrypto if available"
    if surface == "tls":
        return "Force TLS 1.3 where possible; enable hybrid PQ KEX if stack supports it"
    if surface == "config" and ("wifi" in algs or "wlan" in algs):
        return "Remove WEP/TKIP/legacy EAP; move to WPA3/EAP-TLS"
    if surface == "vendor":
        return "Confirm firmware train; apply vendor PQ interim (PPK/hybrid) if available"
    return "Apply hardened config; schedule migration per next column"


def _playbooks_by_role(
    findings: list[dict[str, Any]], profile: dict[str, Any]
) -> dict[str, list[str]]:
    roles_present = set()
    for d in profile.get("_devices") or profile.get("devices") or []:
        if isinstance(d, dict) and d.get("role"):
            roles_present.add(str(d["role"]).lower())
    # Also from findings
    for f in findings:
        if f.get("role"):
            roles_present.add(str(f["role"]).lower())

    catalog = {
        "firewall": [
            "Compare firmware on the firewalls in this inventory with the vendor post-quantum gates.",
            "Enable interim hybrid key exchange on those platforms when the release provides it.",
            "Re-probe management TLS and VPN after the upgrade.",
        ],
        "vpn": [
            "Prefer modern IKE groups on the concentrators in this inventory.",
            "Rotate VPN certificates that fall below the RSA-3072 or P-384 interim floor.",
            "Re-probe IKE after the proposal change.",
        ],
        "windows_server": [
            "Move hosts that require hybrid post-quantum Schannel onto a release that provides it.",
            "Disable legacy TLS on those servers and review certificate bindings.",
        ],
        "web": [
            "Prefer TLS 1.3 on the web listeners in this inventory.",
            "Enable hybrid post-quantum key exchange when the TLS stack already supports it.",
            "Re-probe the listener after the change.",
        ],
        "pki": [
            "Inventory AD CS templates; eliminate SHA-1 / legacy CSP.",
            "Stand up RSA-3072 or P-384 issuance; roadmap ML-DSA.",
            "Re-sign and reissue high-value certificates; update autoenrollment.",
        ],
        "backup": [
            "Enforce AES-256 at rest with strong secrets.",
            "Probe backup console TLS; chase vendor LATICE PQC questionnaire.",
            "Consider pre-encrypting long-retention archives if management plane remains classical.",
        ],
        "wifi_controller": [
            "Eliminate WEP/TKIP; prefer WPA3-Enterprise + EAP-TLS.",
            "Align RADIUS/NPS server certificates with CNSA floors.",
            "Treat controllers without PQ roadmap as Amber/Red for HNDL-sensitive sites.",
        ],
        "linux_server": [
            "Upgrade OpenSSL to 3.5+; OpenSSH to 10.x for PQ KEX.",
            "Harden nginx/apache SSL protocols and curves; prefer TLS 1.3.",
        ],
    }

    out: dict[str, list[str]] = {}
    blob = _profile_blob(profile)
    banned = ("unifi", "front door", "sophos", "cisco", "azure")
    for role in sorted(roles_present):
        steps = catalog.get(role) or []
        kept = [
            step
            for step in steps
            if not any(token in step.lower() and token not in blob for token in banned)
        ]
        if kept:
            out[role] = kept
    if not out:
        out["general"] = [
            "Complete device inventory in the customer profile.",
            "Mitigate remove findings; migrate unsupported equipment.",
            "Enable PQ hybrids where available; re-score to improve executive RAG.",
        ]
    return out


def _executive_toc(profile: dict[str, Any] | None = None) -> list[TocItem]:
    plugin_items: list[TocItem] = []
    for section in report_sections(EXECUTIVE):
        if profile is not None:
            rendered = section.html(profile, _h, False)
            if not str(rendered or "").strip():
                continue
        plugin_items.append(TocItem(section.id, section.label))
    return [
        TocItem("executive-summary", "Executive summary"),
        TocItem("domain-scorecard", "Domain scorecard"),
        TocItem("business-impact", "Business impact"),
        TocItem("leadership-actions", "Priority actions"),
        TocItem("roadmap", "30/90/180-day roadmap"),
        *plugin_items,
    ]


def _technician_toc(profile: dict[str, Any] | None = None, *, inventory: bool = False) -> list[TocItem]:
    plugin_items: list[TocItem] = []
    for section in report_sections(TECHNICIAN):
        if profile is not None:
            rendered = section.html(profile, _h, True)
            if not str(rendered or "").strip():
                continue
        plugin_items.append(TocItem(section.id, section.label))
    items = [
        TocItem("how-to-use", "How to use this pack"),
        TocItem("asset-inventory", "Customer asset inventory"),
        TocItem("backlog", "Mitigation and migration backlog"),
        TocItem("playbooks", "Playbooks by technology"),
        *plugin_items,
        TocItem("evidence-index", "Evidence index"),
        TocItem("validation", "Validation checklist"),
    ]
    if inventory:
        items.append(TocItem("inventory-appendix", "Inventory appendix"))
    return items


def render_executive_html(
    findings: list[dict[str, Any]],
    profile: dict[str, Any],
    readiness: dict[str, Any],
) -> str:
    counts = readiness.get("counts") or {}
    domains = readiness.get("domains") or {}
    rag = str(readiness.get("rag") or RAG_AMBER)
    rag_desc = {
        RAG_GREEN: "Ready for continued operations with monitored PQC adoption.",
        RAG_AMBER: "Conditional readiness — remediation plan required.",
        RAG_RED: "Not ready — urgent cryptographic risk on critical systems.",
    }.get(rag, "")
    labels = {
        "certificates_pki": "Certificates & PKI",
        "tls_web_services": "TLS / web services",
        "ssh_remote_access": "SSH / remote admin",
        "vpn_firewall_network": "VPN, firewall & network gear",
        "endpoints_servers": "Endpoints & servers",
        "backup_identity_cloud": "Backup, identity & cloud",
    }
    actions = _executive_actions(findings, profile)
    if not actions:
        actions = ["Maintain inventory cadence and re-score after the next collection."]

    roadmap = _roadmap_phases(findings, profile)

    parts: list[str] = [
        "<h1 id='executive-summary'>Cryptographic and Quantum Readiness</h1>",
        "<div class='risk-grid'>",
        f"<div class='risk-box'><span class='risk-count'>{_h(rag)}</span><span class='risk-label'>Overall</span></div>",
        f"<div class='risk-box'><span class='risk-count'>{_h(counts.get('remove', 0))}</span><span class='risk-label'>Remove findings</span></div>",
        f"<div class='risk-box'><span class='risk-count'>{_h(counts.get('high_criticality_remove', 0))}</span><span class='risk-label'>High criticality remove</span></div>",
        "</div>",
        f"<p><b>{_h(rag_desc)}</b></p>",
        f"<p>{_h(readiness.get('summary') or '')}</p>",
        "<h2 id='domain-scorecard'>Domain scorecard</h2>",
        "<table><thead><tr><th>Domain</th><th>Status</th></tr></thead><tbody>",
    ]
    for key, label in labels.items():
        parts.append(
            f"<tr><td>{_h(label)}</td><td><b>{_h(_domain_status(findings, key, domains))}</b></td></tr>"
        )
    parts.append("</tbody></table>")
    parts.append("<h2 id='business-impact'>Business impact</h2>")
    for para in _impact_paragraphs(findings):
        parts.append(f"<p>{_h(para)}</p>")
    parts.extend(
        [
            "<h2 id='leadership-actions'>Priority outcomes for leadership</h2>",
            "<ol>",
        ]
    )
    for action in actions[:7]:
        parts.append(f"<li>{_h(str(action).replace('**', ''))}</li>")
    parts.append("</ol>")
    parts.append("<h2 id='roadmap'>Recommended next steps (30 / 90 / 180 days)</h2>")
    for phase, steps in roadmap:
        parts.append(f"<h3>{_h(phase)}</h3><ul>")
        for step in steps:
            parts.append(f"<li>{_h(step)}</li>")
        parts.append("</ul>")
    parts.extend(_sections_html(profile, EXECUTIVE))
    return "".join(parts)


def render_technician_html(
    findings: list[dict[str, Any]],
    profile: dict[str, Any],
    readiness: dict[str, Any],
) -> str:
    devices = [d for d in (profile.get("_devices") or profile.get("devices") or []) if isinstance(d, dict)]
    actionable = [
        f
        for f in findings
        if f.get("posture") in {"remove", "interim_cnsa1", "unknown"} or f.get("unsupported_equipment")
    ]
    actionable.sort(
        key=lambda f: (
            {"high": 0, "medium": 1, "low": 2}.get(str(f.get("criticality") or "medium").lower(), 1),
            {"remove": 0, "interim_cnsa1": 1, "unknown": 2}.get(str(f.get("posture") or "unknown"), 3),
            str(f.get("host") or ""),
        )
    )
    from pqdisco.run_manifest import summarize_run_manifest

    manifest_block = summarize_run_manifest(findings, readiness)
    parts: list[str] = [
        "<h1 id='how-to-use'>Technician Mitigation and Migration Pack</h1>",
        f"<p>Executive rating: <b>{_h(readiness.get('rag'))}</b> - prioritize remove findings on high criticality assets first.</p>",
    ]
    if manifest_block:
        parts.append("<h2 id='run-manifest'>Engagement run manifest (summary)</h2>")
        parts.append("<ul>")
        for line in manifest_block.splitlines():
            text = line.strip()
            if text.startswith("- "):
                parts.append(f"<li>{_h(text[2:])}</li>")
            elif text:
                parts.append(f"<p>{_h(text)}</p>")
        parts.append("</ul>")
    parts.extend(
        [
        "<ol><li>Work Red/remove items on high criticality devices first.</li><li>Each row includes mitigation now and migration target state.</li><li>Re-run pqdisco all after changes.</li></ol>",
        ]
    )
    parts.extend(
        [
            "<h2 id='asset-inventory'>Customer asset inventory</h2>",
            "<table><thead><tr><th>Device</th><th>IP/Host</th><th>Role</th><th>Vendor</th><th>Criticality</th><th>Longevity</th></tr></thead><tbody>",
        ]
    )
    for d in devices:
        parts.append(
            "<tr>"
            f"<td>{_h(d.get('name') or '')}</td>"
            f"<td>{_h(d.get('ip') or '')} / {_h(d.get('hostname') or '')}</td>"
            f"<td>{_h(d.get('role') or '')}</td>"
            f"<td>{_h(d.get('vendor') or '')} {_h(d.get('product') or '')}</td>"
            f"<td>{_h(d.get('criticality') or '')}</td>"
            f"<td>{_h(d.get('data_longevity') or '')}</td>"
            "</tr>"
        )
    parts.append("</tbody></table>")
    parts.extend(
        [
            "<h2 id='backlog'>Mitigation and migration backlog</h2>",
            "<table><thead><tr><th>Priority</th><th>Device/Host</th><th>Surface</th><th>Issue</th><th>Mitigate now</th><th>Migrate to</th></tr></thead><tbody>",
        ]
    )
    for f in actionable[:250]:
        ue = f.get("unsupported_equipment") or {}
        issue = f.get("reason") or ", ".join(f.get("algorithms") or [])[:80]
        migrate = ue.get("upgrade") or f.get("next_action") or "Move to CNSA 2.0 / NIST PQC (ML-KEM / ML-DSA)"
        parts.append(
            "<tr>"
            f"<td>{_h(f.get('criticality') or 'medium')}</td>"
            f"<td>{_h(f.get('device_name') or f.get('host') or '')}</td>"
            f"<td>{_h(f.get('surface') or '')}</td>"
            f"<td>{_h(issue)}</td>"
            f"<td>{_h(_mitigate_now(f))}</td>"
            f"<td>{_h(migrate)}</td>"
            "</tr>"
        )
    parts.append("</tbody></table>")
    parts.append("<h2 id='playbooks'>Playbooks by technology</h2>")
    for role, steps in _playbooks_by_role(findings, profile).items():
        parts.append(f"<div class='finding-card'><div class='finding-header'><h3 class='finding-title'>{_h(role)}</h3></div><div class='finding-body'><ul>")
        for s in steps:
            parts.append(f"<li>{_h(s)}</li>")
        parts.append("</ul></div></div>")
    parts.extend(_sections_html(profile, TECHNICIAN))
    parts.append("<h2 id='evidence-index'>Evidence index (by device)</h2><ul>")
    by_dev: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        by_dev[str(f.get("device_name") or f.get("host") or "unknown")].append(f)
    for dev, items in sorted(by_dev.items()):
        posts = defaultdict(int)
        for f in items:
            posts[str(f.get("posture") or "unknown")] += 1
        parts.append(
            f"<li><b>{_h(dev)}</b>: {len(items)} findings "
            f"({_h(', '.join(f'{k}={v}' for k,v in sorted(posts.items())))})</li>"
        )
    parts.append("</ul>")
    parts.append("<h2 id='validation'>Validation checklist</h2><ul>")
    for line in _validation_items(findings):
        parts.append(f"<li>{_h(line)}</li>")
    parts.append("</ul>")
    return "".join(parts)


def _board_toc() -> list[TocItem]:
    return [
        TocItem("rating", "Rating and scope"),
        TocItem("domain-scorecard", "Domain scorecard"),
        TocItem("business-impact", "Business impact"),
        TocItem("material-findings", "Material findings"),
        TocItem("roadmap", "30/90/180-day roadmap"),
    ]


def render_board_html(
    findings: list[dict[str, Any]],
    profile: dict[str, Any],
    readiness: dict[str, Any],
) -> str:
    counts = readiness.get("counts") or {}
    domains = readiness.get("domains") or {}
    rag = str(readiness.get("rag") or RAG_AMBER)
    labels = {
        "certificates_pki": "Certificates and PKI",
        "tls_web_services": "TLS and web services",
        "ssh_remote_access": "SSH and remote admin",
        "vpn_firewall_network": "VPN, firewall and network",
        "endpoints_servers": "Endpoints and servers",
        "backup_identity_cloud": "Backup, identity and cloud",
    }
    parts = [
        "<h1 id='rating'>Rating and scope</h1>",
        f"<p class='rating-line'>{_h(rag)}</p>",
        f"<p><b>{_h(readiness.get('summary') or '')}</b></p>",
        (
            f"<p>Devices in profile: {_h(readiness.get('device_count', 0))}. "
            f"Evidence items: {_h(counts.get('total', 0))}. "
            f"Remove: {_h(counts.get('remove', 0))}. "
            f"Unknown: {_h(counts.get('unknown', 0))}. "
            f"Run {_h(readiness.get('run_id') or 'current')}.</p>"
        ),
        "<h2 id='domain-scorecard'>Domain scorecard</h2>",
        "<table><thead><tr><th>Domain</th><th>Status</th></tr></thead><tbody>",
    ]
    for key, label in labels.items():
        parts.append(
            f"<tr><td>{_h(label)}</td><td>{_h(_domain_status(findings, key, domains))}</td></tr>"
        )
    parts.append("</tbody></table><h2 id='business-impact'>Business impact</h2>")
    for para in _impact_paragraphs(findings):
        parts.append(f"<p>{_h(para)}</p>")
    parts.extend(
        [
            "<h2 id='material-findings'>Material findings</h2>",
            "<table><thead><tr><th>Device</th><th>Surface</th><th>Issue</th><th>Required action</th></tr></thead><tbody>",
        ]
    )
    material = [
        f
        for f in findings
        if f.get("posture") in {"remove", "unknown"} or f.get("unsupported_equipment")
    ]
    if not material:
        parts.append("<tr><td colspan='4'>No remove or unknown findings in this run.</td></tr>")
    for f in material:
        issue = f.get("reason") or ", ".join(str(a) for a in (f.get("algorithms") or [])[:4])
        action = f.get("next_action") or "See the technical report."
        parts.append(
            "<tr>"
            f"<td>{_h(_device_label(f))}</td>"
            f"<td>{_h(f.get('surface') or '')}</td>"
            f"<td>{_h(issue)}</td>"
            f"<td>{_h(str(action).replace('**', ''))}</td>"
            "</tr>"
        )
    parts.append("</tbody></table>")
    parts.append("<h2 id='roadmap'>Recommended next steps</h2>")
    for phase, steps in _roadmap_phases(findings, profile):
        parts.append(f"<h3>{_h(phase)}</h3><ul>")
        for step in steps:
            parts.append(f"<li>{_h(step)}</li>")
        parts.append("</ul>")
    parts.append(
        "<h2 id='companion'>Companion report</h2>"
        "<p>Config paths, the full backlog, the evidence index, and the validation checklist "
        "are in the technical report (technical_report.pdf). Re-test with a fresh run of this profile.</p>"
    )
    return "".join(parts)


def export_customer_reports(
    findings: list[dict[str, Any]],
    profile: dict[str, Any],
    out_dir: Path,
    *,
    run_id: str | None = None,
    archive_prior: bool = True,
) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    from pqdisco.run_manifest import archive_prior_reports, new_run_id, snapshot_readiness

    rid = run_id or new_run_id()
    if archive_prior:
        archive_prior_reports(out_dir, rid)

    findings = enrich_findings_with_profile(findings, profile)
    readiness = compute_readiness(findings, profile)
    readiness["run_id"] = rid
    reporting = profile.get("reporting") or {}
    from pqdisco.run_manifest import jail_under, safe_report_filename

    written: list[Path] = []

    # Artifacts are written before rendering so report sections can link them.
    from pqdisco.config_exports import export_config_strengthening
    from pqdisco.isolation import export_isolation

    written.extend(export_config_strengthening(findings, profile, out_dir, run_id=rid))
    for exporter in plugins.report_exporters():
        written.extend(exporter.export(findings, profile, out_dir, run_id=rid, readiness=readiness))
    written.extend(export_isolation(findings, profile, out_dir))

    exec_name = safe_report_filename(
        str(reporting.get("executive_filename") or ""),
        default="executive_readiness.md",
    )
    tech_name = safe_report_filename(
        str(reporting.get("technician_filename") or ""),
        default="technician_migration.md",
    )

    exec_md = render_executive_report(findings, profile, readiness)
    tech_md = render_technician_report(findings, profile, readiness)

    from pqdisco.storage import write_text

    p_exec = jail_under(out_dir, out_dir / exec_name)
    p_tech = jail_under(out_dir, out_dir / tech_name)
    write_text(p_exec, exec_md)
    write_text(p_tech, tech_md)
    written.extend([p_exec, p_tech])

    p_exec_html = jail_under(out_dir, out_dir / Path(exec_name).with_suffix(".html").name)
    p_tech_html = jail_under(out_dir, out_dir / Path(tech_name).with_suffix(".html").name)
    exec_html = render_report_shell(
        report_title="Cryptographic and Quantum Readiness Report",
        report_type_tag="Executive Readiness",
        body_html=render_executive_html(findings, profile, readiness),
        profile=profile,
        toc_items=_executive_toc(profile),
    )
    tech_html = render_report_shell(
        report_title="Technician Mitigation and Migration Pack",
        report_type_tag="Technical Migration",
        body_html=render_technician_html(findings, profile, readiness),
        profile=profile,
        toc_items=_technician_toc(profile),
    )
    write_text(p_exec_html, exec_html)
    write_text(p_tech_html, tech_html)
    written.extend([p_exec_html, p_tech_html])

    p_board = jail_under(out_dir, out_dir / "board_report.html")
    p_technical = jail_under(out_dir, out_dir / "technical_report.html")
    write_text(
        p_board,
        render_report_shell(
            report_title="Cryptographic and Quantum Readiness",
            report_type_tag="Board briefing",
            body_html=render_board_html(findings, profile, readiness),
            profile=profile,
            toc_items=_board_toc(),
        ),
    )
    write_text(
        p_technical,
        render_report_shell(
            report_title="Technical Findings and Remediation",
            report_type_tag="Technical findings",
            body_html=render_technician_html(findings, profile, readiness)
            + render_inventory_fragment(findings),
            profile=profile,
            toc_items=_technician_toc(profile, inventory=True),
        ),
    )
    written.extend([p_board, p_technical])

    # Machine-readable readiness JSON
    import json

    rag_path = out_dir / "readiness.json"
    write_text(rag_path, json.dumps(readiness, indent=2))
    written.append(rag_path)

    snap = snapshot_readiness(out_dir, rid, readiness=readiness)
    if snap:
        written.append(snap)

    pdf = plugins.pdf_renderer()
    if pdf is None:
        return written
    cust_name = (
        (readiness.get("customer") or {}).get("name")
        or (profile.get("customer") or {}).get("name")
        or profile.get("organization")
        or "Customer"
    )
    written.extend(
        pdf.export_final_pdfs(
            out_dir,
            customer_name=str(cust_name),
            rag=str(readiness.get("rag") or ""),
            executive_html=p_exec_html,
            technician_html=p_tech_html,
            inventory_html=out_dir / "report.html",
        )
    )
    return written
