"""Regression tests for Bugbot findings."""

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
from pathlib import Path

from pqdisco.merge import merge_dir, normalize_finding, write_jsonl
from pqdisco.profile import RAG_AMBER, RAG_RED, compute_readiness, expand_profile
from pqdisco.score import load_rules, score_findings


def test_ecdsa_not_flagged_as_dsa():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "web",
            "surface": "cert",
            "algorithms": ["ECC", "P-384", "sha384ECDSA"],
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert "dsa" not in (scored.get("matched_rules") or [])
    assert scored["posture"] != "remove" or "dsa" not in str(scored.get("reason", "")).lower()


def test_libressl_not_legacy_tls():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "box",
            "surface": "ssh",
            "algorithms": ["OpenSSH", "OpenSSH_9.9", "LibreSSL 3.3.6"],
            "collector": "test",
            "evidence": {"version_string": "OpenSSH_9.9, LibreSSL 3.3.6"},
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert "legacy_tls" not in (scored.get("matched_rules") or [])
    assert scored["posture"] != "remove" or "Legacy TLS" not in str(scored.get("reason", ""))


def test_sha512rsa_does_not_mask_rsa2048_remove():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "web",
            "surface": "cert",
            "algorithms": ["RSA", "RSA-2048", "sha512RSA"],
            "evidence": {"key_size": 2048},
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored["posture"] == "remove"
    assert "rsa_below_3072" in (scored.get("matched_rules") or [])


def test_tkip_not_masked_by_aes_ccmp():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "ap",
            "surface": "config",
            "algorithms": ["WiFi", "TKIP", "AES-CCMP", "WPA2"],
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored.get("unsupported_equipment") or scored["posture"] == "remove"


def test_iis_https_not_unsupported():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "iis1",
            "surface": "tls",
            "algorithms": ["IIS-HTTPS", "TLSv1.3"],
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    ue = scored.get("unsupported_equipment") or {}
    assert ue.get("id") != "iis_legacy_tls"


def test_wifi_psk_redacted_on_merge():
    f = normalize_finding(
        {
            "host": "laptop",
            "surface": "config",
            "algorithms": ["WiFi", "WPA2"],
            "evidence": {"excerpt": "Authentication : WPA2\nKey Content : supersecretpsk\n"},
            "collector": "test",
        }
    )
    assert "supersecretpsk" not in str(f.get("evidence"))
    assert "[REDACTED]" in str(f.get("evidence"))


def test_collection_meta_skipped(tmp_path: Path):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "collection_meta.json").write_text(
        '{"timestamp":"x","platform":"win","node":"n","profile":"p"}',
        encoding="utf-8",
    )
    write_jsonl(
        raw / "real.jsonl",
        [
            normalize_finding(
                {
                    "host": "h",
                    "surface": "tls",
                    "algorithms": ["TLSv1.3"],
                    "collector": "t",
                }
            )
        ],
    )
    merged = merge_dir(raw)
    assert len(merged) == 1
    assert merged[0]["host"] == "h"


def test_merge_preserves_high_criticality(tmp_path: Path):
    raw = tmp_path / "raw"
    raw.mkdir()
    a = normalize_finding(
        {
            "host": "192.0.2.1",
            "surface": "tls",
            "algorithms": ["TLSv1.3"],
            "collector": "a",
            "key": "same",
        }
    )
    b = dict(a)
    b["criticality"] = "high"
    b["device_name"] = "fw1"
    write_jsonl(raw / "a.jsonl", [a])
    write_jsonl(raw / "b.jsonl", [b])
    merged = merge_dir(raw)
    assert len(merged) == 1
    assert merged[0].get("criticality") == "high"
    assert merged[0].get("device_name") == "fw1"


def test_interim_unsupported_does_not_force_red():
    findings = [
        {
            "host": "backup",
            "surface": "vendor",
            "algorithms": ["acronis"],
            "posture": "interim_cnsa1",
            "criticality": "high",
            "unsupported_equipment": {
                "id": "acronis_no_pqc_roadmap",
                "reason": "roadmap gap",
            },
            "collector": "t",
        }
    ]
    profile = expand_profile(
        {
            "customer": {"id": "x", "name": "X"},
            "devices": [{"name": "backup", "ip": "backup", "criticality": "high", "role": "backup"}],
            "reporting": {"red_if_high_criticality_remove": True},
        }
    )
    r = compute_readiness(findings, profile)
    assert r["rag"] != RAG_RED
    assert r["rag"] in {RAG_AMBER, "Green"}


def test_ecc_key_size_not_scored_as_rsa():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "web",
            "surface": "cert",
            "algorithms": ["ECC", "P-384", "ECDSA"],
            "evidence": {"key_size": 384, "key_algorithm": "ECC"},
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert "rsa_below_3072" not in (scored.get("matched_rules") or [])


def test_device_meta_no_ip_prefix_and_casefold():
    from pqdisco.profile import device_meta_for_host, expand_profile

    profile = expand_profile(
        {
            "customer": {"id": "acme"},
            "devices": [
                {"name": "edge", "ip": "10.0.0.1", "hostname": "dc01.acme.example", "criticality": "high"},
                {"name": "other", "ip": "10.0.0.10", "criticality": "low"},
            ],
        }
    )
    assert device_meta_for_host(profile, "10.0.0.1")["name"] == "edge"
    assert device_meta_for_host(profile, "10.0.0.10")["name"] == "other"
    assert device_meta_for_host(profile, "10.0.0.10").get("criticality") == "low"
    assert device_meta_for_host(profile, "DC01")["name"] == "edge"
    assert device_meta_for_host(profile, "dc01")["name"] == "edge"


def test_merge_dir_customer_scope(tmp_path: Path):
    raw = tmp_path / "raw"
    raw.mkdir()
    write_jsonl(
        raw / "windows_host_acme.jsonl",
        [normalize_finding({"host": "a", "surface": "tls", "algorithms": ["TLSv1.3"], "collector": "t"})],
    )
    write_jsonl(
        raw / "windows_host_other.jsonl",
        [normalize_finding({"host": "b", "surface": "tls", "algorithms": ["TLSv1.0"], "collector": "t"})],
    )
    merged = merge_dir(raw, customer_id="acme")
    assert len(merged) == 1
    assert merged[0]["host"] == "a"


def test_openssl_1_1_package_tag_matches_unsupported():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "linux1",
            "surface": "vendor",
            "algorithms": ["installed_package", "libssl1.1", "openssl/1.1"],
            "collector": "unix.collect_host_crypto",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    ue = scored.get("unsupported_equipment") or {}
    assert ue.get("id") == "openssl_1_1"
    assert scored["posture"] == "remove"


def test_technician_html_escapes_dynamic_fields():
    from pqdisco.customer_reports import render_technician_html
    from pqdisco.profile import expand_profile

    profile = expand_profile(
        {
            "customer": {"id": "acme", "name": "Acme"},
            "devices": [{"name": "web<script>", "ip": "192.0.2.1", "criticality": "high", "role": "web"}],
        }
    )
    findings = [
        {
            "host": "192.0.2.1",
            "device_name": "web<script>",
            "surface": "cert",
            "algorithms": ["RSA"],
            "posture": "remove",
            "criticality": "high",
            "reason": "bad <b>reason</b> & more",
            "next_action": "fix <img>",
        }
    ]
    readiness = {"rag": "Red", "counts": {}, "domains": {}, "summary": "x"}
    html_out = render_technician_html(findings, profile, readiness)
    assert "<script>" not in html_out
    assert "&lt;script&gt;" in html_out
    assert "&lt;b&gt;reason&lt;/b&gt;" in html_out


def test_merge_dir_customer_no_substring(tmp_path: Path):
    from pqdisco.merge import belongs_to_customer, merge_dir

    assert belongs_to_customer("windows_host_acme.jsonl", "acme")
    assert not belongs_to_customer("windows_host_acme-corp.jsonl", "acme")
    assert belongs_to_customer("windows_host_acme-corp.jsonl", "acme-corp")
    assert not belongs_to_customer("windows_host_other.jsonl", "host")
    assert not belongs_to_customer("windows_host_big_shop.jsonl", "shop")
    assert belongs_to_customer("windows_host_big_shop.jsonl", "big_shop")

    raw = tmp_path / "raw"
    raw.mkdir()
    write_jsonl(
        raw / "windows_host_acme.jsonl",
        [normalize_finding({"host": "a", "surface": "tls", "algorithms": ["TLSv1.3"], "collector": "t"})],
    )
    write_jsonl(
        raw / "windows_host_acme-corp.jsonl",
        [normalize_finding({"host": "b", "surface": "tls", "algorithms": ["TLSv1.0"], "collector": "t"})],
    )
    merged = merge_dir(raw, customer_id="acme")
    assert len(merged) == 1
    assert merged[0]["host"] == "a"


def test_device_meta_short_name_collision_returns_empty():
    from pqdisco.profile import device_meta_for_host, expand_profile

    profile = expand_profile(
        {
            "customer": {"id": "acme"},
            "devices": [
                {"name": "app-prod", "ip": "10.0.0.1", "hostname": "app.prod.example", "criticality": "high"},
                {"name": "app-dev", "ip": "10.0.0.2", "hostname": "app.dev.example", "criticality": "low"},
            ],
        }
    )
    # Ambiguous short label "app" must not pick the first device
    assert device_meta_for_host(profile, "app") == {}
    assert device_meta_for_host(profile, "app.prod.example")["name"] == "app-prod"


def test_unifi_rule_ignores_host_usg_token():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "backup-usg-01",
            "surface": "tls",
            "algorithms": ["TLSv1.3"],
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    ue = scored.get("unsupported_equipment") or {}
    assert ue.get("id") != "unifi_no_pq"


def test_adcs_sha1_rule_requires_adcs_context():
    rules = load_rules(rules_dir())
    plain = normalize_finding(
        {
            "host": "web",
            "surface": "cert",
            "algorithms": ["RSA", "sha1RSA"],
            "collector": "windows.Collect-HostCrypto",
        }
    )
    scored, _ = score_findings([plain], rules)
    scored = scored[0]
    ue = scored.get("unsupported_equipment") or {}
    assert ue.get("id") != "adcs_sha1_templates"

    adcs = normalize_finding(
        {
            "host": "dc1",
            "surface": "cert",
            "algorithms": ["ADCS", "SHA1", "sha1RSA"],
            "collector": "windows.Collect-EnterpriseSurfaces",
        }
    )
    scored2, _ = score_findings([adcs], rules)
    scored2 = scored2[0]
    ue2 = scored2.get("unsupported_equipment") or {}
    assert ue2.get("id") == "adcs_sha1_templates"


def test_fqdn_left_label_does_not_cross_match():
    from pqdisco.profile import device_meta_for_host, expand_profile

    profile = expand_profile(
        {
            "customer": {"id": "acme"},
            "devices": [
                {"name": "api1", "ip": "10.0.0.1", "hostname": "api.customer.com", "criticality": "high"},
            ],
        }
    )
    assert device_meta_for_host(profile, "api.other.com") == {}
    assert device_meta_for_host(profile, "api")["name"] == "api1"
    assert device_meta_for_host(profile, "api.customer.com")["name"] == "api1"


def test_wpa_hyphen_needle_matches():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "ap1",
            "surface": "config",
            "algorithms": ["WiFi", "WPA-PSK"],
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    ue = scored.get("unsupported_equipment") or {}
    assert ue.get("id") == "weak_wifi_eap"


def test_schannel_tls10_token_scores_remove():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "win1",
            "surface": "config",
            "algorithms": ["TLS 1.0", "TLSv1.0", "enabled_or_default"],
            "collector": "windows.Collect-HostCrypto",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored["posture"] == "remove"
    assert "legacy_tls" in (scored.get("matched_rules") or []) or scored.get("unsupported_equipment")


def test_probe_tlsv1_normalized_scores_remove():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "web",
            "surface": "tls",
            "algorithms": ["AES256-GCM-SHA384", "TLSv1", "TLSv1.0"],
            "evidence": {"tls_version": "TLSv1"},
            "collector": "network.tls_ssh_probe",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored["posture"] == "remove"


def test_wpa2_aes_not_flagged_weak_wifi():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "ap1",
            "surface": "config",
            "algorithms": ["WiFi", "WPA2", "AES-CCMP"],
            "collector": "unix.collect_host_crypto",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    ue = scored.get("unsupported_equipment") or {}
    assert ue.get("id") != "weak_wifi_eap"


def test_hostapd_wpa2_psk_not_weak():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "ap",
            "surface": "config",
            "algorithms": ["WiFi", "WPA2"],
            "collector": "unix.collect_host_crypto",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert (scored.get("unsupported_equipment") or {}).get("id") != "weak_wifi_eap"


def test_wpa1_supplicant_is_weak():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "laptop",
            "surface": "config",
            "algorithms": ["WiFi", "wpa1", "wpa-"],
            "collector": "unix.collect_host_crypto",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert (scored.get("unsupported_equipment") or {}).get("id") == "weak_wifi_eap"


def test_hostapd_wpa_equals_3_is_weak_not_wpa3():
    """hostapd wpa=3 means WPA1+WPA2 bits, not WPA3."""
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "ap",
            "surface": "config",
            "algorithms": ["WiFi", "WPA2", "wpa1", "wpa-"],
            "collector": "unix.collect_host_crypto",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert (scored.get("unsupported_equipment") or {}).get("id") == "weak_wifi_eap"
    assert scored["posture"] == "remove"
