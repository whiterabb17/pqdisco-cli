from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
from pqdisco.merge import normalize_finding
from pqdisco.score import load_rules, score_findings
from pqdisco.export_report import render_markdown


def test_sophos_xg_unsupported():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "fw1",
            "surface": "vendor",
            "algorithms": ["sophos", "legacy_hardware", "sophos xg"],
            "collector": "vendor.fingerprint",
            "vendor_name": "sophos",
            "product": "xg",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored.get("unsupported_equipment")
    assert scored["unsupported_equipment"]["id"] == "sophos_xg_sg"
    assert scored["posture"] == "remove"


def test_server_2012_unsupported():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "dc1",
            "surface": "host",
            "algorithms": ["windows_os", "Windows Server 2012 R2", "windows_server_2012"],
            "collector": "windows.Collect-EnterpriseSurfaces",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored.get("unsupported_equipment", {}).get("id") == "windows_server_2012"


def test_tls13_evidence_mention_does_not_relabel_as_legacy():
    rules = load_rules(rules_dir())
    modern = normalize_finding(
        {
            "host": "web",
            "surface": "tls",
            "algorithms": ["TLS 1.3", "AES_256_GCM"],
            "evidence": {"note": "probe also checked TLS 1.0"},
            "collector": "tls",
        }
    )
    scored, _ = score_findings([modern], rules)
    reason = str(scored[0].get("reason") or "")
    matched = scored[0].get("unsupported_equipment") or {}
    assert matched.get("id") != "tls10_tls11_stack"
    assert "TLS 1.0/1.1/SSLv3 must be eliminated" not in reason

    legacy = normalize_finding(
        {
            "host": "web",
            "surface": "tls",
            "algorithms": ["TLS 1.0"],
            "collector": "tls",
        }
    )
    scored_legacy, _ = score_findings([legacy], rules)
    assert scored_legacy[0].get("unsupported_equipment", {}).get("id") == "tls10_tls11_stack"
    legacy_reason = str(scored_legacy[0].get("reason") or "")
    assert "Legacy TLS" in legacy_reason or "TLS 1.0/1.1/SSLv3 must be eliminated" in legacy_reason


def test_report_includes_unsupported_section():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "ap1",
            "surface": "config",
            "algorithms": ["WiFi", "WEP", "TKIP"],
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    md = render_markdown(scored, "t")
    assert "Unsupported or PQC-incapable" in md
