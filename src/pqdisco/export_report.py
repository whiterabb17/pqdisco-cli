"""Markdown and standardized HTML technical inventory reports."""

from __future__ import annotations

import html
import re
from collections import Counter
from pathlib import Path
from typing import Any

from pqdisco.report_shell import TocItem, markdown_to_basic_html, render_report_shell


_WEAK_OFFERS = (
    "3des",
    "ssh-dss",
    "hmac-md5",
    "tlsv1.0",
    "tls 1.0",
    "tlsv1.1",
    "sslv3",
    "diffie-hellman-group1",
)
# group1 must not match group14 / group16; other needles stay plain substrings.
_WEAK_OFFER_RE = re.compile(
    r"(?<![a-z0-9])(?:3des|ssh-dss|hmac-md5|tlsv1\.0|tls 1\.0|tlsv1\.1|sslv3|"
    r"diffie-hellman-group1(?![0-9]))(?![a-z0-9])",
    re.IGNORECASE,
)


def _algorithm_tokens(finding: dict[str, Any]) -> list[str]:
    raw = finding.get("algorithms") or []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        raw = [str(raw)]
    return [str(item).strip() for item in raw if str(item).strip()]


def _weak_offers(tokens: list[str]) -> list[str]:
    found: list[str] = []
    for token in tokens:
        if _WEAK_OFFER_RE.search(token) and token not in found:
            found.append(token)
    return found


def render_inventory_fragment(findings: list[dict[str, Any]]) -> str:
    """One row per finding for the technical book. Paths and offers only — no evidence JSON."""
    parts = [
        "<h2 id='inventory-appendix'>Inventory appendix</h2>",
        "<table><thead><tr><th>Device</th><th>Surface</th><th>Posture</th><th>Algorithms</th></tr></thead><tbody>",
    ]
    if not findings:
        parts.append("<tr><td colspan='4'>No findings in this run.</td></tr>")
    for finding in findings:
        tokens = _algorithm_tokens(finding)
        shown = tokens[:8]
        extra = len(tokens) - len(shown)
        summary = ", ".join(shown)
        if extra > 0:
            summary = f"{summary} +{extra} more" if summary else f"+{extra} more"
        cell = html.escape(summary, quote=True)
        posture = str(finding.get("posture") or "")
        if posture != "remove":
            weak = _weak_offers(tokens)
            if weak:
                cell += "<br>Also offered, not acceptable: " + html.escape(", ".join(weak), quote=True)
        device = finding.get("device_name") or finding.get("host") or ""
        parts.append(
            "<tr>"
            f"<td>{html.escape(str(device), quote=True)}</td>"
            f"<td>{html.escape(str(finding.get('surface') or ''), quote=True)}</td>"
            f"<td>{html.escape(posture, quote=True)}</td>"
            f"<td>{cell}</td>"
            "</tr>"
        )
    parts.append("</tbody></table>")
    return "".join(parts)


def _group_by_posture(findings: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        p = str(f.get("posture") or "unknown")
        groups.setdefault(p, []).append(f)
    return groups


def render_markdown(findings: list[dict[str, Any]], profile_name: str = "scan") -> str:
    counts = Counter(str(f.get("posture") or "unknown") for f in findings)
    lines: list[str] = [
        f"# PQC / CNSA Discovery Report - {profile_name}",
        "",
        "## Summary",
        "",
        f"- Total findings: **{len(findings)}**",
    ]
    for posture, n in sorted(counts.items(), key=lambda x: (-x[1], x[0])):
        lines.append(f"- `{posture}`: {n}")
    lines.extend(["", "## Priority actions (remove)", ""])
    removes = [f for f in findings if f.get("posture") == "remove"]
    if not removes:
        lines.append("_No `remove` findings._")
    else:
        lines.append("| Host | Surface | Algorithms | Next action |")
        lines.append("|------|---------|------------|-------------|")
        for f in removes[:200]:
            algs = ", ".join(f.get("algorithms") or [])
            lines.append(
                f"| {f.get('host')} | {f.get('surface')} | {algs} | {f.get('next_action') or f.get('reason')} |"
            )

    unsupported = [f for f in findings if f.get("unsupported_equipment")]
    lines.extend(["", "## Unsupported or PQC-incapable equipment / apps", ""])
    if not unsupported:
        lines.append("_No unsupported-equipment rule hits._")
    else:
        lines.append("| Host | Product rule | Why | Upgrade path |")
        lines.append("|------|--------------|-----|--------------|")
        seen: set[str] = set()
        for f in unsupported[:150]:
            ue = f.get("unsupported_equipment") or {}
            rid = str(ue.get("id") or "")
            key = f"{f.get('host')}|{rid}"
            if key in seen:
                continue
            seen.add(key)
            lines.append(f"| {f.get('host')} | `{rid}` | {ue.get('reason')} | {ue.get('upgrade')} |")

    surfaces = Counter(str(f.get("surface") or "unknown") for f in findings)
    lines.extend(["", "## Coverage by surface", ""])
    for surface, n in sorted(surfaces.items()):
        lines.append(f"- `{surface}`: {n}")

    lines.extend(["", "## All findings by posture", ""])
    for posture, items in sorted(_group_by_posture(findings).items()):
        lines.append(f"### {posture} ({len(items)})")
        lines.append("")
        for f in items[:100]:
            algs = ", ".join(f.get("algorithms") or [])
            lines.append(f"- **{f.get('host')}** / `{f.get('surface')}` - {algs} - {f.get('reason') or ''}")
            vr = f.get("vendor_roadmap")
            if isinstance(vr, dict) and vr.get("next_gates"):
                gates = "; ".join(vr["next_gates"][:2])
                lines.append(f"  - Vendor ({vr.get('vendor')}): {gates}")
            ue = f.get("unsupported_equipment")
            if isinstance(ue, dict) and ue.get("upgrade"):
                lines.append(f"  - Upgrade: {ue.get('upgrade')}")
        lines.append("")

    lines.extend(
        [
            "## Notes",
            "",
            "- Scoring follows `rules/cnsa_algorithms.yaml` (NSA CSA / CNSA 1.0 & 2.0).",
            "- Vendor annotations from `rules/vendor_roadmaps.yaml` (public roadmaps; re-verify).",
            "- EOL / incapable gear from `rules/unsupported_equipment.yaml`.",
            "- Surfaces expected: cert, tls, ssh, config, vendor, cloud, host (Wi-Fi, VPN, AD CS, IIS, backup).",
            "- This report is inventory guidance, not a penetration-test exploit result.",
            "",
        ]
    )
    return "\n".join(lines)


def _inventory_toc() -> list[TocItem]:
    return [
        TocItem("summary", "Summary"),
        TocItem("priority-actions-remove", "Priority actions (remove)"),
        TocItem("unsupported-or-pqc-incapable-equipment-apps", "Unsupported equipment/apps"),
        TocItem("coverage-by-surface", "Coverage by surface"),
        TocItem("all-findings-by-posture", "All findings by posture"),
        TocItem("notes", "Notes"),
    ]


def render_html(
    markdown_text: str,
    title: str = "PQC Discovery Report",
    profile: dict[str, Any] | None = None,
    report_type_tag: str = "Technical Inventory",
) -> str:
    profile = profile or {}
    body_html = markdown_to_basic_html(markdown_text)
    return render_report_shell(
        report_title=title,
        report_type_tag=report_type_tag,
        body_html=body_html,
        profile=profile,
        toc_items=_inventory_toc(),
    )


def export_reports(
    findings: list[dict[str, Any]],
    out_dir: Path,
    formats: list[str],
    profile_name: str = "scan",
    profile: dict[str, Any] | None = None,
) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    from pqdisco.storage import write_text

    md = render_markdown(findings, profile_name=profile_name)
    if "markdown" in formats or "md" in formats:
        p = out_dir / "report.md"
        write_text(p, md)
        written.append(p)
    if "html" in formats:
        p = out_dir / "report.html"
        write_text(
            p,
            render_html(md, title=f"Technical Inventory - {profile_name}", profile=profile),
        )
        written.append(p)
    return written
