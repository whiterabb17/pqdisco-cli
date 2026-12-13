"""Technician config-strengthening snippet exports (human-reviewed; never auto-apply)."""

from __future__ import annotations

import hashlib
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from string import Template
from typing import Any

import yaml

from pqdisco.paths import rules_dir
from pqdisco.run_manifest import sanitize_path_id

_SSH_WEAK_DH = re.compile(
    r"(?<![a-z0-9-])(?:diffie-hellman-group1(?![0-9])|diffie-hellman-group14-sha1)(?![a-z0-9-])",
    re.IGNORECASE,
)


@dataclass
class ConfigAction:
    template_id: str
    finding: dict[str, Any]
    host: str
    host_id: str
    surface: str
    posture: str
    issue: str
    filename: str
    rel: str = ""


def _templates_dir() -> Path:
    return rules_dir() / "config_templates"


def _load_index(template_dir: Path | None = None) -> dict[str, Any]:
    root = template_dir or _templates_dir()
    idx = root / "index.yaml"
    if not idx.is_file():
        return {"templates": {}}
    data = yaml.safe_load(idx.read_text(encoding="utf-8")) or {}
    return data if isinstance(data, dict) else {"templates": {}}


def _alg_blob(finding: dict[str, Any]) -> str:
    algs = finding.get("algorithms") or []
    if not isinstance(algs, list):
        algs = [str(algs)]
    return " ".join(str(a) for a in algs)


def _evidence_dict(finding: dict[str, Any]) -> dict[str, Any]:
    ev = finding.get("evidence")
    return ev if isinstance(ev, dict) else {}


def _is_actionable(finding: dict[str, Any]) -> bool:
    if finding.get("unsupported_equipment"):
        return True
    return str(finding.get("posture") or "") in {"remove", "interim_cnsa1", "unknown"}


def _classify_template(finding: dict[str, Any]) -> str | None:
    """Pick the most specific template id for a finding."""
    if not _is_actionable(finding):
        return None
    algs = _alg_blob(finding).lower()
    surface = str(finding.get("surface") or "").lower()
    ev = _evidence_dict(finding)
    path = str(ev.get("path") or ev.get("registry_path") or "").lower()
    posture = str(finding.get("posture") or "")

    # Web-server config paths win over generic TLS tokens
    if "tls_config" in algs or "nginx" in path or "apache" in path or "httpd" in path or "haproxy" in path:
        if "nginx" in path or "nginx" in algs:
            return "nginx_tls13_hybrid"
        if "apache" in path or "httpd" in path or "apache" in algs:
            return "apache_tls13"
        if "haproxy" in path or "haproxy" in algs:
            return "haproxy_tls13"

    legacy_tls = any(
        x in algs for x in ("tlsv1.0", "tls 1.0", "tlsv1.1", "tls 1.1", "sslv3")
    )
    # Require an explicit Schannel signal. A plain tls/host/config surface with
    # TLS 1.0 (e.g. network.tls_ssh_probe) must not pick the Windows .ps1 template.
    schannel_signal = "schannel" in algs or "schannel" in path
    if legacy_tls and schannel_signal and "schannel-cipher" not in algs:
        return "schannel_disable_legacy_tls"

    if "schannel-cipher" in algs or (
        "schannel" in algs and posture in {"remove", "interim_cnsa1"} and not legacy_tls
    ):
        return "schannel_cipher_floor"

    if "iis-https" in algs or ("iis" in algs and surface in {"tls", "config", "host"}):
        return "iis_tls13_bindings"

    if surface == "ssh" or "kexalgorithms" in algs or "sshd" in algs:
        return "sshd_pq_kex"
    if _SSH_WEAK_DH.search(algs):
        return "sshd_pq_kex"

    if posture == "remove":
        return "generic_remove"
    return None


def _path_segment(value: str, *, field: str) -> str:
    """One path segment. ``sanitize_path_id`` rejects traversal; labels fall back to a safe id."""
    from pqdisco.run_manifest import coerce_path_id

    text = str(value or "").strip() or "item"
    try:
        seg = sanitize_path_id(text, field=field)
    except ValueError:
        seg = coerce_path_id(text, field=field, default="item")
    if ".." in seg or "/" in seg or "\\" in seg or seg.startswith(("/", "\\")):
        return "item"
    return seg


def _snippet_name(action_host: str, surface: str, template_id: str, filename: str, short: str) -> str:
    suffix = Path(filename).suffix.lower()
    if suffix not in {".md", ".conf", ".ps1"}:
        suffix = ".md"
    device = _path_segment(action_host, field="device")
    surface_seg = _path_segment(surface or "surface", field="surface")
    template_seg = _path_segment(template_id, field="template")
    return f"{device}-{surface_seg}-{template_seg}-{short}{suffix}"


def select_config_actions(findings: list[dict[str, Any]]) -> list[ConfigAction]:
    index = _load_index()
    templates = index.get("templates") or {}
    actions: list[ConfigAction] = []
    seen_counts: dict[str, int] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        tid = _classify_template(f)
        if not tid:
            continue
        meta = templates.get(tid) or {}
        filename = str(meta.get("file") or f"{tid}.md")
        host = str(f.get("device_name") or f.get("host") or "unknown")
        try:
            host_id = sanitize_path_id(
                str(f.get("host_id") or host.split(".")[0] or host),
                field="host_id",
            )
        except ValueError:
            host_id = _path_segment(str(f.get("host_id") or host), field="host_id")
        surface = str(f.get("surface") or "")
        posture = str(f.get("posture") or "unknown")
        issue = str(f.get("reason") or _alg_blob(f) or "strengthen crypto")[:200]
        identity = "\n".join([host, surface, posture, issue, tid])
        n = seen_counts.get(identity, 0)
        seen_counts[identity] = n + 1
        short = hashlib.sha256(f"{identity}\n{n}".encode("utf-8")).hexdigest()[:8]
        rel_name = _snippet_name(host, surface, tid, filename, short)
        actions.append(
            ConfigAction(
                template_id=tid,
                finding=f,
                host=host,
                host_id=host_id,
                surface=surface,
                posture=posture,
                issue=issue,
                filename=filename,
                rel=f"{host_id}/{rel_name}",
            )
        )
    return actions


def _safe_subst(template_text: str, mapping: dict[str, str]) -> str:
    # string.Template uses $id; escape stray $ that aren't placeholders
    class _T(Template):
        delimiter = "$"
        idpattern = r"[_a-z][_a-z0-9]*"

    try:
        return _T(template_text).safe_substitute(mapping)
    except Exception:  # noqa: BLE001
        out = template_text
        for k, v in mapping.items():
            out = out.replace(f"${k}", v)
        return out


def render_action(
    action: ConfigAction,
    *,
    template_dir: Path | None = None,
    run_id: str = "",
) -> tuple[str, str]:
    """Return (relative_path under config_snippets/, file contents)."""
    root = template_dir or _templates_dir()
    src = root / action.filename
    if not src.is_file():
        body = (
            f"# Missing template {action.filename}\n"
            f"# host={action.host} posture={action.posture}\n"
            f"# DO NOT apply blindly.\n"
        )
    else:
        body = src.read_text(encoding="utf-8")
    mapping = {
        "host": action.host,
        "host_id": action.host_id,
        "posture": action.posture,
        "run_id": run_id or str(action.finding.get("run_id") or ""),
        "issue": action.issue,
        "surface": action.surface,
        "evidence_json": "",
    }
    text = _safe_subst(body, mapping)
    header = (
        f"# Device: {action.host}\n"
        f"# Surface: {action.surface}\n"
        f"# Posture: {action.posture}\n"
        f"# Issue: {action.issue}\n"
        "# DO NOT apply blindly. Human review required. Validate with pqdisco probe.\n\n"
    )
    text = header + text
    rel = action.rel or f"{action.host_id}/{_snippet_name(action.host, action.surface, action.template_id, action.filename, 'item')}"
    if ".." in rel or rel.startswith(("/", "\\")) or "\\" in rel:
        rel = f"{action.host_id}/item.md"
    return rel, text


def export_config_strengthening(
    findings: list[dict[str, Any]],
    profile: dict[str, Any],
    out_dir: Path,
    *,
    run_id: str | None = None,
    template_dir: Path | None = None,
) -> list[Path]:
    """Write config_snippets/, INDEX.md, and config_snippets.zip under out_dir parent or out_dir.

    ``out_dir`` should be the report directory; snippets go to ``out_dir/config_snippets``.
    """
    snippets_root = out_dir / "config_snippets"
    if snippets_root.exists():
        for p in snippets_root.rglob("*"):
            if p.is_file():
                p.unlink()
    snippets_root.mkdir(parents=True, exist_ok=True)

    rid = run_id or ""
    actions = select_config_actions(findings)
    written: list[Path] = []
    index_rows: list[str] = [
        "# Config strengthening exports",
        "",
        "Human-reviewed change-ticket aids only — **do not apply blindly**. "
        "Validate with `pqdisco probe` / `pqdisco all` after changes.",
        "",
        f"Run ID: `{rid or 'n/a'}`",
        "",
        "| Host | Surface | Posture | Issue | File |",
        "|------|---------|---------|-------|------|",
    ]
    rows: list[dict[str, str]] = []

    for action in actions:
        rel, text = render_action(action, template_dir=template_dir, run_id=rid)
        dest = snippets_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        written.append(dest)
        index_rows.append(
            f"| {action.host} | {action.surface} | {action.posture} | "
            f"{action.issue.replace('|', '/')} | `{rel}` |"
        )
        rows.append(
            {
                "host": action.host,
                "surface": action.surface,
                "posture": action.posture,
                "issue": action.issue,
                "rel": rel,
                "template_id": action.template_id,
            }
        )

    if not actions:
        index_rows.append("| — | — | — | No actionable config exports for this run | — |")

    index_path = snippets_root / "INDEX.md"
    index_path.write_text("\n".join(index_rows) + "\n", encoding="utf-8")
    written.append(index_path)

    zip_path = out_dir / "config_snippets.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in snippets_root.rglob("*"):
            if p.is_file():
                zf.write(p, arcname=p.relative_to(snippets_root).as_posix())
    written.append(zip_path)

    profile["_config_export_meta"] = {
        "count": len(actions),
        "index": "config_snippets/INDEX.md",
        "zip": "config_snippets.zip",
        "rows": rows,
    }
    return written


def markdown_config_section(profile: dict[str, Any]) -> str:
    meta = profile.get("_config_export_meta") or {}
    if not meta:
        return ""
    lines = [
        "",
        "## Config strengthening exports",
        "",
        "Paste-ready snippets for change tickets (Schannel, IIS, sshd, nginx/apache/haproxy). "
        "**Do not apply blindly** — review, then validate with `pqdisco probe`.",
        "",
        f"- Index: [`{meta.get('index')}`]({meta.get('index')})",
        f"- Bundle: [`{meta.get('zip')}`]({meta.get('zip')}) ({meta.get('count', 0)} findings)",
        "",
        "| Device | Surface | Posture | Issue | File |",
        "|--------|---------|---------|-------|------|",
    ]
    rows = meta.get("rows") or []
    if not rows:
        lines.append("| — | — | — | No actionable config exports for this run | — |")
    for row in rows:
        issue = str(row.get("issue") or "").replace("|", "/")
        rel = str(row.get("rel") or "")
        lines.append(
            f"| {row.get('host')} | {row.get('surface')} | {row.get('posture')} | "
            f"{issue} | `config_snippets/{rel}` |"
        )
    lines.append("")
    return "\n".join(lines)


def html_config_section(profile: dict[str, Any], *, escape) -> str:
    meta = profile.get("_config_export_meta") or {}
    if not meta:
        return ""
    parts = [
        "<h2 id='config-exports'>Config strengthening exports</h2>",
        "<p>Paste-ready snippets for change tickets. "
        "<b>Do not apply blindly</b> — review, then validate with pqdisco probe.</p>",
        "<ul>",
        f"<li>Index: <code>{escape(meta.get('index'))}</code></li>",
        f"<li>Bundle: <code>{escape(meta.get('zip'))}</code> "
        f"({escape(str(meta.get('count', 0)))} findings)</li>",
        "</ul>",
        "<table><thead><tr><th>Device</th><th>Surface</th><th>Posture</th><th>Issue</th><th>File</th></tr></thead><tbody>",
    ]
    rows = meta.get("rows") or []
    if not rows:
        parts.append("<tr><td colspan='5'>No actionable config exports for this run.</td></tr>")
    for row in rows:
        parts.append(
            "<tr>"
            f"<td>{escape(row.get('host'))}</td>"
            f"<td>{escape(row.get('surface'))}</td>"
            f"<td>{escape(row.get('posture'))}</td>"
            f"<td>{escape(row.get('issue'))}</td>"
            f"<td><code>config_snippets/{escape(row.get('rel'))}</code></td>"
            "</tr>"
        )
    parts.append("</tbody></table>")
    return "".join(parts)
