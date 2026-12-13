"""Config strengthening snippet exports."""

from __future__ import annotations

import html
import zipfile
from pathlib import Path

from pqdisco.config_exports import (
    export_config_strengthening,
    html_config_section,
    select_config_actions,
)
from pqdisco.customer_reports import export_customer_reports, render_technician_html
from pqdisco.profile import compute_readiness
from pqdisco.schema import make_finding


def test_plain_tls_probe_does_not_pick_schannel_template():
    finding = make_finding(
        host="web",
        surface="tls",
        algorithms=["TLS 1.0"],
        evidence={"note": "probe"},
        collector="network.tls_ssh_probe",
    )
    finding["posture"] = "remove"
    finding["reason"] = "TLS 1.0/1.1/SSLv3 must be eliminated"
    actions = select_config_actions([finding])
    assert len(actions) == 1
    assert actions[0].template_id == "generic_remove"


def test_select_schannel_legacy_and_sshd():
    findings = [
        make_finding(
            host="dc01",
            surface="config",
            algorithms=["Schannel", "TLSv1.0", "enabled"],
            evidence={"path": "SCHANNEL\\Protocols\\TLS 1.0"},
            collector="windows",
        ),
        make_finding(
            host="app01",
            surface="ssh",
            algorithms=["KexAlgorithms", "curve25519-sha256"],
            evidence={"sshd_T": True},
            collector="unix",
        ),
        make_finding(
            host="dc01",
            surface="config",
            algorithms=["Schannel-cipher-suite", "AES256-GCM", "enabled"],
            evidence={"registry_path": "SCHANNEL\\Ciphers"},
            collector="windows",
        ),
    ]
    for f in findings:
        f["posture"] = "remove"
        f["reason"] = "flagged"
    actions = select_config_actions(findings)
    ids = {a.template_id for a in actions}
    assert "schannel_disable_legacy_tls" in ids
    assert "sshd_pq_kex" in ids
    assert "schannel_cipher_floor" in ids


def test_export_writes_index_zip_and_do_not_apply(tmp_path: Path):
    findings = [
        make_finding(
            host="web01",
            host_id="web01",
            surface="config",
            algorithms=["tls_config", "TLSv1.0"],
            evidence={"path": "/etc/nginx/nginx.conf"},
            collector="unix",
        )
    ]
    findings[0]["posture"] = "remove"
    findings[0]["reason"] = "legacy tls"
    profile = {"customer": {"id": "acme", "name": "Acme"}}
    out = tmp_path / "report"
    paths = export_config_strengthening(findings, profile, out, run_id="run-test")
    assert any(p.name == "INDEX.md" for p in paths)
    assert (out / "config_snippets.zip").is_file()
    nginx = list((out / "config_snippets").rglob("*nginx_tls13_hybrid*.conf"))
    assert nginx, "expected nginx template"
    text = nginx[0].read_text(encoding="utf-8")
    assert "DO NOT apply blindly" in text
    assert "web01" in text
    assert profile.get("_config_export_meta", {}).get("count", 0) >= 1


def test_export_customer_reports_includes_config_snippets(tmp_path: Path):
    findings = [
        make_finding(
            host="dc01",
            host_id="dc01",
            surface="config",
            algorithms=["Schannel", "TLSv1.1", "enabled"],
            evidence={"registry_path": "SCHANNEL"},
            collector="windows",
            customer_id="acme",
        )
    ]
    findings[0]["posture"] = "remove"
    findings[0]["criticality"] = "high"
    profile = {
        "customer": {"id": "acme", "name": "Acme"},
        "devices": [
            {
                "name": "dc01",
                "ip": "192.0.2.10",
                "role": "windows_server",
                "vendor": "microsoft",
                "criticality": "high",
            }
        ],
    }
    out = tmp_path / "report"
    written = export_customer_reports(findings, profile, out, run_id="r1", archive_prior=False)
    assert (out / "config_snippets" / "INDEX.md").is_file()
    assert (out / "config_snippets.zip").is_file()
    tech = (out / "technician_migration.md").read_text(encoding="utf-8")
    assert "Config strengthening exports" in tech
    assert any("config_snippets" in str(p) for p in written)


def test_one_hardened_config_per_finding(tmp_path: Path):
    shared = dict(host="edge", host_id="edge", surface="cert", collector="test")
    first = make_finding(**shared, algorithms=["RSA-2048"], evidence={"blob": {"tls": "1.0"}})
    second = make_finding(**shared, algorithms=["SHA-1"], evidence={"blob": {"note": "x"}})
    idle = make_finding(**shared, algorithms=["TLS 1.3"], evidence={"checked": "TLS 1.0"})
    first["posture"] = "remove"
    first["reason"] = "rsa-2048 below interim floor"
    second["posture"] = "remove"
    second["reason"] = "sha1-cert"
    idle["posture"] = "pq_hybrid"
    idle["reason"] = "acceptable hybrid"
    findings = [first, second, idle]
    actions = select_config_actions(findings)
    assert len(actions) == 2
    assert len({a.rel for a in actions}) == 2
    profile: dict = {"customer": {"id": "acme", "name": "Acme"}}
    out = tmp_path / "report"
    export_config_strengthening(findings, profile, out, run_id="run-items")
    files = [
        p
        for p in (out / "config_snippets").rglob("*")
        if p.is_file() and p.name != "INDEX.md"
    ]
    assert len(files) == 2
    index = (out / "config_snippets" / "INDEX.md").read_text(encoding="utf-8")
    assert "rsa-2048 below interim floor" in index
    assert "sha1-cert" in index
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert "evidence_json" not in text
        assert "Issue:" in text
        assert "DO NOT apply blindly" in text
        assert "{" not in text
    names = zipfile.ZipFile(out / "config_snippets.zip").namelist()
    assert all("\\" not in name for name in names)
    assert sum(1 for name in names if name.endswith(".md") and name != "INDEX.md") == 2
    section = html_config_section(profile, escape=html.escape)
    assert section.count("<tr>") == 3
    assert "<pre>" not in section
    assert "rsa-2048 below interim floor" in section
    assert "sha1-cert" in section
    body = render_technician_html(findings, profile, compute_readiness(findings, profile))
    assert "config_snippets/" in body
    assert "rsa-2048 below interim floor" in body
    assert "sha1-cert" in body
    assert "<pre>" not in body
