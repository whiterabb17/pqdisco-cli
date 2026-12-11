from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
from pathlib import Path

from pqdisco.merge import normalize_finding
from pqdisco.score import load_rules, score_findings


def test_flag_ed25519_as_remove():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "box1",
            "surface": "ssh",
            "algorithms": ["ssh-ed25519"],
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored["posture"] == "remove"
    assert "eddsa" in scored.get("matched_rules", []) or scored["reason"]


def test_mlkem_hybrid_posture():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "edge",
            "surface": "tls",
            "algorithms": ["X25519MLKEM768", "TLSv1.3"],
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored["posture"] in {"pq_hybrid", "target_cnsa2"}


def test_rsa_2048_remove():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "web",
            "surface": "cert",
            "algorithms": ["RSA"],
            "evidence": {"key_size": 2048},
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored["posture"] == "remove"


def test_score_preserves_confidence():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "asset_id": "conf-test",
            "host": "edge",
            "surface": "tls",
            "algorithms": ["TLS1_3"],
            "collector": "test",
            "confidence": 0.93,
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored["confidence"] == 0.93


def test_rsa_3072_interim():
    rules = load_rules(rules_dir())
    f = normalize_finding(
        {
            "host": "web",
            "surface": "cert",
            "algorithms": ["RSA-3072"],
            "evidence": {"key_size": 3072},
            "collector": "test",
        }
    )
    scored, _ = score_findings([f], rules)
    scored = scored[0]
    assert scored["posture"] == "interim_cnsa1"
