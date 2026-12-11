"""Intermediate finding schema helpers (Phase 1 evidence contract)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any


SURFACES = frozenset(
    {
        "cert",
        "tls",
        "ssh",
        "config",
        "lib",
        "cloud",
        "vendor",
        "host",
        "x509_chain",
        "trust_store",
        "secure_boot",
        "tpm",
        "rot",
        "ike",
        "unknown",
    }
)

POSTURES = frozenset(
    {
        "remove",
        "interim_cnsa1",
        "target_cnsa2",
        "pq_hybrid",
        "ok_symmetric",
        "unknown",
    }
)

# Contract fields required for agent ingest / scoring / UI history
CONTRACT_FIELDS = frozenset(
    {
        "asset_id",
        "surface",
        "algorithms",
        "evidence",
        "collector",
        "customer_id",
        "run_id",
        "host_id",
        "collected_at",
        "confidence",
    }
)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def asset_id(host: str, surface: str, key: str) -> str:
    raw = f"{host}|{surface}|{key}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def primary_rule_id(finding: dict[str, Any]) -> str:
    """Most specific rule behind a finding's posture (unsupported rule wins)."""
    ue = finding.get("unsupported_equipment") or {}
    if isinstance(ue, dict) and ue.get("id"):
        return f"unsupported:{ue['id']}"
    for rid in finding.get("matched_rules") or []:
        rid = str(rid)
        if rid and not rid.startswith("unsupported:"):
            return rid
    return str(finding.get("posture") or "unknown")


_NO_EVIDENCE_TOKENS = frozenset({
    "ike_no_response", "collector_error", "collector_missing", "remote_ssh_stub", "unknown_tls",
})
_NO_EVIDENCE_SUFFIXES = ("_probe_error", "_probe_failed", "_unavailable")
_NO_EVIDENCE_KEYS = ("error", "testssl_error")


def is_assessed_evidence(finding: dict[str, Any]) -> bool:
    """True when a finding is real evidence, not a failed probe / collector error."""
    ev = finding.get("evidence") or {}
    if isinstance(ev, dict) and any(k in ev and ev[k] is not None for k in _NO_EVIDENCE_KEYS):
        return False
    algs = {str(a) for a in finding.get("algorithms") or []}
    return not (algs & _NO_EVIDENCE_TOKENS) and not any(a.endswith(_NO_EVIDENCE_SUFFIXES) for a in algs)


def assessed_scope(findings: list[dict[str, Any]]) -> set[tuple[str, str]]:
    """(host, surface) pairs that produced real evidence in a run."""
    return {
        (str(f.get("host_id") or f.get("host") or ""), str(f.get("surface") or ""))
        for f in findings
        if isinstance(f, dict) and is_assessed_evidence(f)
    }


def finding_rule_key(finding: dict[str, Any]) -> str:
    """Stable cross-run key for one weakness on one asset.

    Device-level unsupported-equipment hits key on host + rule so changes in
    collected algorithm tokens do not fork the item; other findings key on
    asset_id + rule.
    """
    rule = primary_rule_id(finding)
    host = str(finding.get("host_id") or finding.get("host") or "")
    if rule.startswith("unsupported:"):
        raw = f"{host}|{rule}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:20]
    aid = str(finding.get("asset_id") or asset_id(host, str(finding.get("surface") or ""), "na"))
    return hashlib.sha256(f"{aid}|{rule}".encode("utf-8")).hexdigest()[:20]


def make_finding(
    *,
    host: str,
    surface: str,
    algorithms: list[str],
    evidence: dict[str, Any] | None = None,
    collector: str = "unknown",
    key: str | None = None,
    extra: dict[str, Any] | None = None,
    customer_id: str = "",
    run_id: str = "",
    host_id: str | None = None,
    confidence: float = 0.8,
    collected_at: str | None = None,
) -> dict[str, Any]:
    surface = surface if surface in SURFACES else "unknown"
    key = key or "|".join(algorithms) or "na"
    algs = list(algorithms)
    ts = collected_at or utc_now()
    finding: dict[str, Any] = {
        "asset_id": asset_id(host, surface, key),
        "host": host,
        "host_id": host_id or host,
        "surface": surface,
        "algorithms": algs,
        "algorithm_or_protocol": ", ".join(str(a) for a in algs) if algs else "",
        "evidence": evidence or {},
        "collector": collector,
        "timestamp": ts,
        "collected_at": ts,
        "customer_id": customer_id,
        "run_id": run_id,
        "confidence": float(confidence),
    }
    if extra:
        finding.update(extra)
    return finding


def dumps_jsonl(findings: list[dict[str, Any]]) -> str:
    return "\n".join(json.dumps(f, ensure_ascii=False, sort_keys=True) for f in findings) + (
        "\n" if findings else ""
    )


def loads_jsonl(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out
