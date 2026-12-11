from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
from pathlib import Path

from pqdisco.customer_reports import export_customer_reports, enrich_findings_with_profile
from pqdisco.merge import normalize_finding
from pqdisco.profile import RAG_AMBER, RAG_GREEN, RAG_RED, compute_readiness, expand_profile, load_customer_profile
from pqdisco.score import load_rules, score_findings


def test_expand_devices_to_tls_ssh_vendors():
    raw = {
        "customer": {"id": "acme", "name": "Acme"},
        "devices": [
            {
                "name": "fw1",
                "ip": "192.0.2.1",
                "hostname": "fw1.example",
                "role": "firewall",
                "vendor": "cisco",
                "product": "asa",
                "version": "9.19",
                "criticality": "high",
                "probes": {"tls": True, "ssh": True},
            },
            {
                "name": "web1",
                "ip": "192.0.2.20",
                "role": "web",
                "criticality": "high",
                "probes": {"tls": True, "tls_port": 443, "sni": "www.example", "ssh": False},
            },
        ],
    }
    p = expand_profile(raw)
    assert p["profile_name"] == "acme"
    assert p["organization"] == "Acme"
    assert len(p["tls_targets"]) == 2
    assert any(t["host"] == "192.0.2.1" and t["criticality"] == "high" for t in p["tls_targets"])
    assert any(t.get("sni") == "www.example" for t in p["tls_targets"])
    assert len(p["ssh_targets"]) == 1
    assert p["ssh_targets"][0]["host"] == "192.0.2.1"
    assert len(p["vendors"]) == 1
    assert p["vendors"][0]["name"] == "cisco"
    assert "fw1" in p["_device_index"]


def test_load_example_customer_profile():
    path = examples_dir() / "customer_profile.example.yaml"
    p = load_customer_profile(path)
    assert p["customer"]["id"] == "acme-corp"
    assert len(p["devices"]) >= 5
    assert len(p["tls_targets"]) >= 5
    assert any(v["name"] == "sophos" for v in p["vendors"])


def test_readiness_red_on_high_criticality_remove():
    findings = [
        normalize_finding(
            {
                "host": "192.0.2.1",
                "surface": "tls",
                "algorithms": ["TLSv1.0"],
                "posture": "remove",
                "criticality": "high",
                "collector": "test",
            }
        )
    ]
    profile = expand_profile(
        {
            "customer": {"id": "x", "name": "X"},
            "devices": [{"name": "fw", "ip": "192.0.2.1", "role": "firewall", "criticality": "high"}],
            "reporting": {"red_if_high_criticality_remove": True},
        }
    )
    findings = enrich_findings_with_profile(findings, profile)
    r = compute_readiness(findings, profile)
    assert r["rag"] == RAG_RED


def test_readiness_amber_on_medium_remove():
    findings = [
        {
            "host": "web",
            "surface": "cert",
            "algorithms": ["RSA-2048"],
            "posture": "remove",
            "criticality": "medium",
            "collector": "test",
        }
    ]
    r = compute_readiness(findings, {"reporting": {"amber_if_any_remove": True}})
    assert r["rag"] == RAG_AMBER


def test_readiness_green_when_pq_ok():
    findings = [
        {
            "host": "edge",
            "surface": "tls",
            "algorithms": ["X25519MLKEM768"],
            "posture": "pq_hybrid",
            "collector": "test",
        }
    ]
    r = compute_readiness(findings, {})
    assert r["rag"] == RAG_GREEN


def test_export_customer_reports(tmp_path: Path, monkeypatch):
    import pqdisco.customer_reports as cr

    monkeypatch.setattr(
        cr,
        "export_final_pdfs",
        lambda *args, **kwargs: [tmp_path / "final_report.pdf"],
        raising=False,
    )
    rules = load_rules(rules_dir())
    profile = load_customer_profile(examples_dir() / "customer_profile.example.yaml")
    raw = [
        normalize_finding(
            {
                "host": "192.0.2.1",
                "surface": "vendor",
                "algorithms": ["cisco", "asa", "cisco-9.19"],
                "collector": "test",
                "criticality": "high",
                "device_name": "fw-edge-01",
                "role": "firewall",
            }
        ),
        normalize_finding(
            {
                "host": "192.0.2.20",
                "surface": "cert",
                "algorithms": ["RSA"],
                "evidence": {"key_size": 2048},
                "collector": "test",
                "criticality": "high",
                "device_name": "web01",
            }
        ),
    ]
    scored, _ = score_findings(raw, rules)
    written = export_customer_reports(scored, profile, tmp_path)
    names = {p.name for p in written}
    assert "executive_readiness.md" in names
    assert "technician_migration.md" in names
    assert "executive_readiness.html" in names
    assert "technician_migration.html" in names
    assert "readiness.json" in names
    exec_text = (tmp_path / "executive_readiness.md").read_text(encoding="utf-8")
    assert "Cryptographic & Quantum Readiness" in exec_text
    assert "Acme Corporation" in exec_text
    assert any(tag in exec_text for tag in (RAG_RED, RAG_AMBER, RAG_GREEN))
    tech = (tmp_path / "technician_migration.md").read_text(encoding="utf-8")
    assert "Mitigation & migration" in tech
    assert "fw-edge-01" in tech or "192.0.2.1" in tech
