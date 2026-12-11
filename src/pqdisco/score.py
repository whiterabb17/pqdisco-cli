"""Score findings against CNSA / NSA CSA rules."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from pqdisco.versions import compare_versions, evaluate_gates, primary_gate


def load_rules(rules_dir: Path) -> dict[str, Any]:
    cnsa_path = rules_dir / "cnsa_algorithms.yaml"
    vendor_path = rules_dir / "vendor_roadmaps.yaml"
    unsupported_path = rules_dir / "unsupported_equipment.yaml"
    platform_path = rules_dir / "platform_capabilities.yaml"
    cnsa = yaml.safe_load(cnsa_path.read_text(encoding="utf-8")) if cnsa_path.exists() else {}
    vendor = yaml.safe_load(vendor_path.read_text(encoding="utf-8")) if vendor_path.exists() else {}
    unsupported = (
        yaml.safe_load(unsupported_path.read_text(encoding="utf-8")) if unsupported_path.exists() else {}
    )
    platform = yaml.safe_load(platform_path.read_text(encoding="utf-8")) if platform_path.exists() else {}
    return {"cnsa": cnsa or {}, "vendor": vendor or {}, "unsupported": unsupported or {}, "platform": platform or {}}


def _unsupported_blob(finding: dict[str, Any], fields: list[str] | None = None) -> str:
    field_map = {
        "host": str(finding.get("host") or ""),
        "surface": str(finding.get("surface") or ""),
        "collector": str(finding.get("collector") or ""),
        "product": str(finding.get("product") or ""),
        "vendor_name": str(finding.get("vendor_name") or ""),
        "algorithms": " ".join(str(a) for a in (finding.get("algorithms") or [])),
        "evidence": json_blob(dict(finding.get("evidence") or {})),
    }
    if fields:
        parts = [field_map[f] for f in fields if f in field_map]
    else:
        parts = list(field_map.values())
    return " ".join(parts).lower()


def apply_unsupported(
    finding: dict[str, Any], unsupported: dict[str, Any]
) -> dict[str, Any]:
    """Flag older/unsupported equipment and apps that cannot meet modern crypto."""
    products = unsupported.get("products") or []
    full_blob = _unsupported_blob(finding)
    hits: list[dict[str, Any]] = []
    for prod in products:
        require = [str(x).lower() for x in (prod.get("require_any") or [])]
        if require and not any(_token_in_blob(full_blob, r) for r in require):
            continue
        fields = prod.get("match_fields")
        blob = _unsupported_blob(finding, list(fields)) if fields else full_blob
        for needle in prod.get("match_any") or []:
            if _token_in_blob(blob, str(needle).lower()):
                hits.append(prod)
                break
    if not hits:
        return finding
    # Prefer strongest (remove over interim)
    chosen = hits[0]
    for h in hits:
        if h.get("posture") == "remove":
            chosen = h
            break
    finding = dict(finding)
    finding["unsupported_equipment"] = {
        "id": chosen.get("id"),
        "reason": chosen.get("reason"),
        "upgrade": chosen.get("upgrade"),
        "matched_ids": [h.get("id") for h in hits],
    }
    eos = next((str(h["eos"]) for h in [chosen, *hits] if h.get("eos")), "")
    if eos:
        finding["unsupported_equipment"]["eos"] = eos
    # Escalate posture unless already remove from crypto rules
    new_posture = chosen.get("posture") or "remove"
    if finding.get("posture") != "remove":
        finding["posture"] = new_posture
        finding["reason"] = chosen.get("reason") or finding.get("reason")
        finding["next_action"] = chosen.get("upgrade") or finding.get("next_action")
    else:
        # Keep remove but attach upgrade path
        finding["next_action"] = chosen.get("upgrade") or finding.get("next_action")
    finding.setdefault("matched_rules", [])
    if isinstance(finding["matched_rules"], list):
        finding["matched_rules"] = list(finding["matched_rules"]) + [
            f"unsupported:{chosen.get('id')}"
        ]
    return finding


def _token_in_blob(blob_lower: str, needle_lower: str) -> bool:
    """Substring match that avoids embedding short tokens inside larger identifiers.

    Examples: 'dsa' must not match inside 'ecdsa'; 'ssl' must not match inside 'openssl'.
    Longer / punctuated needles still use plain substring containment.
    """
    if not needle_lower:
        return False
    # Longer or punctuated patterns (hyphen/dot/plus/etc.): plain containment.
    # Hyphen must count as punctuation so needles like "wpa-" match "wpa-psk".
    if len(needle_lower) >= 16 or re.search(r"[^a-z0-9_]", needle_lower):
        return needle_lower in blob_lower
    return (
        re.search(
            rf"(?<![a-z0-9]){re.escape(needle_lower)}(?![a-z0-9])",
            blob_lower,
        )
        is not None
    )


def _match_any(text: str, patterns: list[str]) -> str | None:
    lower = text.lower()
    for p in patterns:
        if _token_in_blob(lower, p.lower()):
            return p
    return None


def _looks_like_rsa(algorithms: list[str], evidence: dict[str, Any]) -> bool:
    blob = " ".join(str(a) for a in algorithms).lower()
    if any(x in blob for x in ("ecc", "ecdsa", "ecdh", "ec public", "id-ecpublickey")):
        return False
    # An EC/EdDSA key signed by an RSA CA carries an RSA signature token; key_size is then curve bits.
    key_alg = str(evidence.get("key_algorithm") or "").upper()
    if key_alg and key_alg not in ("RSA", "UNKNOWN"):
        return False
    if re.search(r"(?<![\w-])(p-(256|384|521)|secp\d+r1|prime256v1|ed25519|ed448)(?![\w])", blob):
        return False
    if any("rsa" in str(a).lower() for a in algorithms):
        return True
    oid = str(evidence.get("signature_oid") or "").lower()
    if "rsa" in oid or oid.startswith("1.2.840.113549"):
        return True
    # key_size alone is insufficient (ECC also exposes KeySize)
    return False


def _rsa_bits(algorithms: list[str], evidence: dict[str, Any]) -> int | None:
    if not _looks_like_rsa(algorithms, evidence):
        # Still allow explicit RSA-NNNN tokens
        for a in algorithms:
            m = re.search(r"RSA[-_]?(\d{3,5})", a, re.I)
            if m:
                return int(m.group(1))
        return None
    if "key_size" in evidence and evidence["key_size"] is not None:
        try:
            return int(evidence["key_size"])
        except (TypeError, ValueError):
            pass
    for a in algorithms:
        m = re.search(r"RSA[-_]?(\d{3,5})", a, re.I)
        if m:
            return int(m.group(1))
        m = re.search(r"(\d{3,5})\s*bit", a, re.I)
        if m and "rsa" in a.lower():
            return int(m.group(1))
    return None


# Rules that are true PQ / CNSA2 destinations — safe to short-circuit early.
_EARLY_PQ_RULE_IDS = frozenset({"mlkem", "mldsa", "lms_xmss", "slhdsa"})


def classify_algorithms(
    algorithms: list[str] | Any,
    evidence: dict[str, Any],
    cnsa: dict[str, Any],
) -> tuple[str, str, list[str]]:
    """Return posture, reason, matched_rule_ids."""
    algorithms = _safe_algorithms(algorithms)
    evidence = dict(evidence or {}) if isinstance(evidence, dict) else {}
    # Match on declared algorithms (+ compact evidence fields), not raw config excerpts
    # (excerpts caused false positives e.g. Wi-Fi dumps matching ECC tokens).
    compact_ev = {
        k: v
        for k, v in (evidence or {}).items()
        if k
        in {
            "key_size",
            "signature_oid",
            "tls_version",
            "cipher",
            "banner",
            "version",
            "product",
            "vendor",
            "openssl_version",
        }
    }
    blob = " ".join(str(a) for a in algorithms) + " " + json_blob(compact_ev)
    matched: list[str] = []
    next_actions = cnsa.get("next_actions") or {}

    # 1) Real PQ / hybrid destinations ONLY (not AES/SHA/EAP — those must not mask removes)
    for rule in cnsa.get("target_cnsa2", {}).get("algorithms", []):
        rid = str(rule.get("id") or "")
        if rid not in _EARLY_PQ_RULE_IDS:
            continue
        hit = _match_any(blob, rule.get("match") or [])
        if hit:
            matched.append(rid or "cnsa2")
            posture = rule.get("posture", "target_cnsa2")
            return posture, next_actions.get(posture, posture), matched

    # 2) RSA size (only when algorithms look like RSA — not ECC KeySize)
    bits = _rsa_bits(algorithms, evidence)
    rsa_rules = cnsa.get("rsa_rules") or {}
    if bits is not None:
        if bits < int(rsa_rules.get("below_3072", {}).get("max_bits_exclusive", 3072)):
            matched.append("rsa_below_3072")
            return (
                "remove",
                rsa_rules.get("below_3072", {}).get("reason", "RSA < 3072"),
                matched,
            )
        matched.append("rsa_ge_3072")
        return (
            "interim_cnsa1",
            "RSA ≥ 3072 — CNSA 1.0 interim",
            matched,
        )

    # 3) Flag remove (classical weak / CSA inventory) before soft "ok" tokens
    for rule in cnsa.get("flag_remove", {}).get("algorithms", []):
        hit = _match_any(blob, rule.get("match") or [])
        if hit:
            matched.append(rule.get("id", "flag"))
            return "remove", rule.get("reason", next_actions.get("remove", "")), matched

    # 4) Interim CNSA 1.0
    for rule in cnsa.get("interim_cnsa1", {}).get("algorithms", []):
        hit = _match_any(blob, rule.get("match") or [])
        if hit:
            matched.append(rule.get("id", "cnsa1"))
            return "interim_cnsa1", next_actions.get("interim_cnsa1", ""), matched

    # 5) Soft destination / approved symmetric (AES, WPA3, SHA-512, …)
    for rule in cnsa.get("target_cnsa2", {}).get("algorithms", []):
        rid = str(rule.get("id") or "")
        if rid in _EARLY_PQ_RULE_IDS:
            continue
        hit = _match_any(blob, rule.get("match") or [])
        if hit:
            matched.append(rid or "cnsa2")
            posture = rule.get("posture", "target_cnsa2")
            return posture, next_actions.get(posture, posture), matched

    # 6) Allowed ECC curves alone
    allowed = [c.lower() for c in cnsa.get("ecc_allowed_curves") or []]
    for a in algorithms:
        al = a.lower()
        if any(c in al for c in allowed):
            matched.append("ecc_allowed")
            return "interim_cnsa1", next_actions.get("interim_cnsa1", ""), matched

    return "unknown", next_actions.get("unknown", "Classify manually"), matched


def _safe_algorithms(algorithms: Any) -> list[str]:
    """Coerce collector tokens to strings without raising on exotic types."""
    if algorithms is None:
        return []
    if not isinstance(algorithms, list):
        algorithms = [algorithms]
    out: list[str] = []
    for item in algorithms:
        try:
            out.append(str(item))
        except Exception:  # noqa: BLE001
            out.append("unknown")
    return out


def _safe_confidence(value: Any, default: float = 0.8) -> float:
    if value is None:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def json_blob(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for k, v in (evidence or {}).items():
        try:
            parts.append(f"{k}={v}")
        except Exception:  # noqa: BLE001
            parts.append(f"{k}=?")
    return " ".join(parts)


def _root_role(finding: dict[str, Any], roles: set[str]) -> str | None:
    ev = finding.get("evidence") or {}
    role = str(ev.get("cert_role") or "").lower()
    if role in roles:
        return role
    if str(finding.get("surface") or "") == "rot" and "rot" in roles:
        return "rot"
    return None


def apply_root_context(finding: dict[str, Any], cnsa: dict[str, Any]) -> dict[str, Any]:
    """Re-grade trust anchors / CAs / RoT with root-specific posture and next action."""
    block = cnsa.get("root_rules") or {}
    roles = {str(r).lower() for r in block.get("roles") or []}
    role = _root_role(finding, roles)
    if not role:
        return finding
    algorithms = _safe_algorithms(finding.get("algorithms"))
    ev = finding.get("evidence") or {}
    blob = " ".join(algorithms)
    bits = _rsa_bits(algorithms, ev) if str(ev.get("key_algorithm") or "RSA").upper() == "RSA" else None
    if ev.get("immutable") is True:
        blob += " immutable_rot"
    for rule in block.get("rules") or []:
        rule_roles = {str(r).lower() for r in rule.get("roles") or []}
        if rule_roles and role not in rule_roles:
            continue
        if rule.get("key_algorithm") == "RSA":
            if bits is None:
                continue
            if "max_bits_exclusive" in rule and not bits < int(rule["max_bits_exclusive"]):
                continue
            if "min_bits" in rule and bits < int(rule["min_bits"]):
                continue
        elif rule.get("match") and not _match_any(blob, rule["match"]):
            continue
        elif not rule.get("match") and not rule_roles:
            continue
        out = dict(finding)
        rid = f"root:{rule.get('id')}"
        out["root_context"] = {
            "role": role,
            "rule": rule.get("id"),
            "mitigation": rule.get("mitigation"),
            "immutable": rule.get("id") == "immutable_rot",
        }
        out["matched_rules"] = [rid] + [m for m in (finding.get("matched_rules") or []) if m != rid]
        if out.get("posture") != "remove" or rule.get("posture") == "remove":
            out["posture"] = rule.get("posture") or out.get("posture")
        out["next_action"] = rule.get("next_action") or out.get("next_action")
        out["reason"] = f"{role} anchor: {rule.get('id')}"
        return out
    return finding


def apply_signing_context(finding: dict[str, Any], cnsa: dict[str, Any]) -> dict[str, Any]:
    """Code / package / token signing keys: CNSA 2.0 signing guidance (LMS/XMSS, ML-DSA) and mitigation."""
    ev = finding.get("evidence") or {}
    kind = str(ev.get("signing_kind") or "").lower()
    block = (cnsa.get("signing_rules") or {}).get(kind) if kind else None
    if not isinstance(block, dict) or finding.get("root_context"):
        return finding
    out = dict(finding)
    mitigation = "vendor_dependency" if ev.get("vendor_managed") else block.get("mitigation")
    out["signing_context"] = {"kind": kind, "mitigation": mitigation, "deadline": block.get("deadline")}
    if out.get("posture") in ("remove", "interim_cnsa1", "unknown"):
        rid = f"signing:{kind}"
        out["matched_rules"] = [rid] + [m for m in (finding.get("matched_rules") or []) if m != rid]
        action = block.get("next_action")
        if action:
            out["next_action"] = action
    return out


def annotate_vendor(finding: dict[str, Any], vendor_rules: dict[str, Any]) -> dict[str, Any]:
    name = (
        str(finding.get("vendor_name") or finding.get("product") or "")
        or str((finding.get("evidence") or {}).get("vendor") or "")
    ).lower()
    key = None
    for cand in ("microsoft", "cisco", "sophos", "acronis", "unifi", "ubiquiti", "fortinet"):
        if cand in name or cand in finding.get("collector", "").lower():
            key = "unifi" if cand == "ubiquiti" else cand
            break
    if not key:
        host_ev = str((finding.get("evidence") or {}).get("product") or "").lower()
        for cand in ("cisco", "sophos", "acronis", "unifi", "fortinet", "asa", "xgs", "udm", "fortigate"):
            if cand in host_ev:
                key = {
                    "asa": "cisco",
                    "xgs": "sophos",
                    "udm": "unifi",
                    "fortigate": "fortinet",
                }.get(cand, cand)
                break
    if not key or key not in vendor_rules:
        return finding
    vr = vendor_rules[key]
    finding["vendor_roadmap"] = {
        "vendor": key,
        "commitment": vr.get("commitment"),
        "enable_now": vr.get("enable_now"),
        "gaps": vr.get("gaps"),
        "next_gates": vr.get("next_gates"),
    }
    return finding


def _set_gates(finding: dict[str, Any], results: list[dict[str, Any]]) -> dict[str, Any]:
    if not results:
        return finding
    finding = dict(finding)
    finding["version_gates"] = list(finding.get("version_gates") or []) + results
    # matched_rules / next_action stay untouched: POA&M keys derive from them, gates get their own items.
    finding["version_gate"] = primary_gate(finding["version_gates"])
    return finding


def apply_version_gates(finding: dict[str, Any], vendor_rules: dict[str, Any]) -> dict[str, Any]:
    """Evaluate vendor ``version_gates`` for appliance findings carrying product/version."""
    vendor = str((finding.get("vendor_roadmap") or {}).get("vendor") or "")
    if not vendor or not isinstance(vendor_rules.get(vendor), dict):
        return finding
    ev = finding.get("evidence") or {}
    product = str(finding.get("product") or ev.get("product") or "")
    version = str(finding.get("version") or ev.get("version") or "")
    if not product and not version:
        return finding
    return _set_gates(finding, evaluate_gates(vendor_rules[vendor].get("version_gates"), product, version))


_BARE_VERSION = re.compile(r"v?\d+(?:\.\d+)*(?:[a-z]\d*)?$", re.I)


def _platform_version(finding: dict[str, Any], spec: dict[str, Any]) -> str:
    ev = finding.get("evidence") or {}
    word = re.escape(str(spec.get("product") or "").split()[0].lower())
    near = re.compile(rf"{word}[\s_/-]*(?:for[\s_-]*windows[\s_-]*)?v?(\d+(?:\.\d+)+[a-z]?)", re.I)
    for key in spec.get("version_from") or []:
        values = (finding.get("algorithms") or []) if key == "algorithms" else [ev.get(key)]
        for raw in values:
            s = str(raw or "").strip()
            if not s:
                continue
            m = near.search(s)
            if m:
                return m.group(1)
            # Bare fallback only for values that are themselves a version ("26100", "3.0.13"), never banners.
            if key != "algorithms" and _BARE_VERSION.match(s):
                return s
    return ""


def apply_platform_gates(finding: dict[str, Any], platform: dict[str, Any]) -> dict[str, Any]:
    """OS / crypto-library capability gates (Windows hybrid TLS build, OpenSSL 3.5, OpenSSH 10)."""
    surface = str(finding.get("surface") or "")
    blob = " ".join(str(a).lower() for a in finding.get("algorithms") or [])
    blob += " " + str(finding.get("collector") or "").lower()
    blob += " " + str((finding.get("evidence") or {}).get("banner") or "").lower()
    results: list[dict[str, Any]] = []
    for gate, spec in (platform or {}).items():
        if not isinstance(spec, dict) or surface not in (spec.get("surfaces") or []):
            continue
        if not any(str(m).lower() in blob for m in spec.get("match_any") or []):
            continue
        current = _platform_version(finding, spec)
        if not current:
            continue
        results.append(
            {
                "gate": gate,
                "product": spec.get("product") or gate,
                "required": str(spec.get("min")),
                "current": current,
                "met": compare_versions(current, spec.get("min")) >= 0,
                "kind": "platform",
                "unlocks": spec.get("unlocks", ""),
                "upgrade": spec.get("upgrade", ""),
            }
        )
    return _set_gates(finding, results)


def score_findings(
    findings: list[dict[str, Any]], rules: dict[str, Any]
) -> tuple[list[dict[str, Any]], int]:
    cnsa = rules.get("cnsa") or {}
    vendor = rules.get("vendor") or {}
    unsupported = rules.get("unsupported") or {}
    platform = rules.get("platform") or {}
    scored: list[dict[str, Any]] = []
    error_count = 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        prior_confidence = _safe_confidence(f.get("confidence"), default=0.8)
        try:
            posture, reason, matched = classify_algorithms(
                f.get("algorithms"),
                f.get("evidence"),
                cnsa,
            )
            out = dict(f)
            out["algorithms"] = _safe_algorithms(f.get("algorithms"))
            out["posture"] = posture
            out["reason"] = reason
            out["matched_rules"] = matched
            out["next_action"] = (cnsa.get("next_actions") or {}).get(posture, reason)
            out = apply_root_context(out, cnsa)
            out = apply_signing_context(out, cnsa)
            out = annotate_vendor(out, vendor)
            out = apply_version_gates(out, vendor)
            out = apply_platform_gates(out, platform)
            out = apply_unsupported(out, unsupported)
        except Exception:  # noqa: BLE001 — unknown tokens must not abort the engagement score pass
            error_count += 1
            out = dict(f)
            out["algorithms"] = _safe_algorithms(f.get("algorithms"))
            unknown_msg = (cnsa.get("next_actions") or {}).get("unknown", "Classify manually")
            out["posture"] = "unknown"
            out["reason"] = unknown_msg
            out["matched_rules"] = []
            out["next_action"] = unknown_msg
        out["confidence"] = prior_confidence
        scored.append(out)
    return scored, error_count
