"""Merge collector JSON/JSONL outputs into a unified finding list."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pqdisco.schema import loads_jsonl, make_finding


def _as_list(data: Any) -> list[dict[str, Any]]:
    if data is None:
        return []
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        if "findings" in data and isinstance(data["findings"], list):
            return [x for x in data["findings"] if isinstance(x, dict)]
        return [data]
    return []


_SECRET_EVIDENCE_KEYS = frozenset(
    {
        "key_content",
        "psk",
        "password",
        "shared_key",
        "api_token",
        "api_key",
        "authorization",
        "bearer",
        "token",
        "private_key",
        "client_secret",
        "connection_string",
        "secret",
        "access_key",
        "secret_access_key",
    }
)


def _redact_secrets(evidence: dict[str, Any]) -> dict[str, Any]:
    """Strip Wi-Fi PSKs / API tokens / key material that may linger in collector output."""
    import re

    out: dict[str, Any] = {}
    for k, v in evidence.items():
        kl = k.lower()
        if kl in _SECRET_EVIDENCE_KEYS:
            out[k] = "[REDACTED]"
            continue
        if isinstance(v, str):
            text = v
            if re.search(r"(?i)key content\s*:", text) or re.search(r"(?i)key material\s*:", text):
                text = re.sub(
                    r"(?im)(Key Content|Key Material|Shared Key)\s*:\s*.+$",
                    r"\1 : [REDACTED]",
                    text,
                )
            if re.search(r"(?i)bearer\s+[a-z0-9._\-]{8,}", text):
                text = re.sub(r"(?i)bearer\s+[a-z0-9._\-]+", "Bearer [REDACTED]", text)
            out[k] = text
            continue
        if isinstance(v, dict):
            if kl == "headers":
                redacted_h: dict[str, Any] = {}
                for hk, hv in v.items():
                    if hk.lower() in {"authorization", "api_key", "x-api-key"}:
                        redacted_h[hk] = "[REDACTED]"
                    else:
                        redacted_h[hk] = hv
                out[k] = redacted_h
            else:
                out[k] = _redact_secrets(v)
            continue
        if isinstance(v, list):
            out[k] = [_redact_secrets(x) if isinstance(x, dict) else x for x in v]
            continue
        out[k] = v
    return out


def normalize_finding(raw: dict[str, Any], default_collector: str = "import") -> dict[str, Any]:
    if "asset_id" in raw and "algorithms" in raw and "host" in raw:
        # Already in schema; fill defaults
        out = dict(raw)
        out.setdefault("surface", "unknown")
        out.setdefault("evidence", {})
        out.setdefault("collector", default_collector)
        out.setdefault("customer_id", "")
        out.setdefault("run_id", "")
        out.setdefault("host_id", out.get("host") or "unknown")
        out.setdefault("collected_at", out.get("timestamp") or "")
        out.setdefault("confidence", 0.8)
        if not isinstance(out.get("algorithms"), list):
            out["algorithms"] = [str(out.get("algorithms"))]
        algs = out.get("algorithms") or []
        if isinstance(algs, list) and algs and not out.get("algorithm_or_protocol"):
            out["algorithm_or_protocol"] = ", ".join(str(a) for a in algs)
        if isinstance(out.get("evidence"), dict):
            out["evidence"] = _redact_secrets(out["evidence"])
        return out

    host = str(raw.get("host") or raw.get("hostname") or raw.get("target") or "localhost")
    surface = str(raw.get("surface") or raw.get("type") or "unknown")
    algs = raw.get("algorithms") or raw.get("algorithm") or []
    if isinstance(algs, str):
        algs = [algs]
    algs = [str(a) for a in algs]
    evidence = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {}
    for k in ("subject", "issuer", "port", "sni", "path", "version", "product", "banner"):
        if k in raw and k not in evidence:
            evidence[k] = raw[k]
    evidence = _redact_secrets(evidence)
    keep = {
        k: v
        for k, v in raw.items()
        if k.startswith("vendor_")
        or k
        in (
            "product",
            "version",
            "posture",
            "criticality",
            "device_name",
            "role",
            "data_longevity",
            "unsupported_equipment",
            "reason",
            "next_action",
            "matched_rules",
        )
    }
    return make_finding(
        host=host,
        surface=surface,
        algorithms=algs,
        evidence=evidence,
        collector=str(raw.get("collector") or default_collector),
        key=str(raw.get("key") or raw.get("path") or "|".join(algs) or host),
        extra=keep,
    )


def load_path(path: Path) -> list[dict[str, Any]]:
    from pqdisco.storage import read_bytes

    if not path.exists():
        return []
    # PowerShell Set-Content often writes UTF-8 BOM; storage decrypts PQDENC1.
    text = read_bytes(path).decode("utf-8-sig", errors="replace")
    if path.suffix.lower() == ".jsonl":
        return [normalize_finding(x, default_collector=path.stem) for x in loads_jsonl(text)]
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # Try JSONL fallback
        return [normalize_finding(x, default_collector=path.stem) for x in loads_jsonl(text)]
    return [normalize_finding(x, default_collector=path.stem) for x in _as_list(data)]


_SKIP_MERGE_NAMES = frozenset(
    {
        "collection_meta.json",
        "collection_meta.jsonl",
        "readme.json",
    }
)

_MERGE_PRESERVE_KEYS = (
    "criticality",
    "device_name",
    "role",
    "data_longevity",
    "vendor_name",
    "product",
    "version",
    "unsupported_equipment",
    "posture",
    "reason",
    "next_action",
    "customer_id",
    "run_id",
    "host_id",
    "collected_at",
    "confidence",
    "algorithm_or_protocol",
)


# Public: Enterprise agent ingest remaps raw member basenames using the same prefixes.
SCOPED_RAW_PREFIXES = (
    "windows_host_",
    "windows_enterprise_",
    "unix_host_",
    "vendors_",
    "network_probes_",
    "azure_",
    "acdi_",
    "artifact_scan_",
    "enterprise_",
)


def customer_id_from_filename(filename: str) -> str | None:
    """Return the customer id encoded after a known collector prefix, else None.

    Supports host-scoped agent names ``{prefix}{customer}__{host_id}.jsonl``.
    """
    name = Path(filename).name.lower()
    if Path(name).suffix.lower() not in {".json", ".jsonl"}:
        return None
    for pref in SCOPED_RAW_PREFIXES:
        if name.startswith(pref):
            stem = Path(name[len(pref) :]).stem
            if "__" in stem:
                stem = stem.split("__", 1)[0]
            return stem or None
    return None


def belongs_to_customer(filename: str, customer_id: str) -> bool:
    """True when filename is scoped for exactly ``customer_id``.

    Strips known collector prefixes and requires equality on the customer
    segment so ``shop`` does not match ``windows_host_big_shop.jsonl``.
    Host-scoped ``windows_host_acme__dc01.jsonl`` still belongs to ``acme``.
    """
    cid = (customer_id or "").strip().lower()
    if not cid:
        return True
    extracted = customer_id_from_filename(filename)
    if extracted is None:
        # Unscoped legacy files are excluded when a customer filter is active
        return False
    return extracted == cid


def discover_customer_ids(raw_dir: Path) -> list[str]:
    """Infer customer ids from scoped collector filenames under raw_dir."""
    found: set[str] = set()
    if not raw_dir.exists():
        return []
    for path in raw_dir.rglob("*"):
        if not path.is_file():
            continue
        cid = customer_id_from_filename(path.name)
        if cid:
            found.add(cid)
    return sorted(found)


def merge_dir(raw_dir: Path, *, customer_id: str | None = None) -> list[dict[str, Any]]:
    """Merge raw collector outputs.

    When ``customer_id`` is set, only files scoped with that id
    (``*_ <id>.jsonl``) are merged — prevents cross-customer scoring in shared ``out/raw``.
    """
    findings: list[dict[str, Any]] = []
    if not raw_dir.exists():
        return findings
    cid = (customer_id or "").strip() or None
    for path in sorted(raw_dir.rglob("*")):
        if not path.is_file():
            continue
        name_l = path.name.lower()
        if name_l in _SKIP_MERGE_NAMES or name_l.startswith("collection_meta"):
            continue
        if path.suffix.lower() not in {".json", ".jsonl"}:
            continue
        if cid and not belongs_to_customer(path.name, cid):
            continue
        findings.extend(load_path(path))
    # Dedup by asset_id keeping richest algorithms + customer metadata
    by_id: dict[str, dict[str, Any]] = {}
    crit_rank = {"high": 3, "medium": 2, "low": 1}

    def _keep_meta(prev: dict[str, Any], nxt: dict[str, Any]) -> None:
        for k in _MERGE_PRESERVE_KEYS:
            if nxt.get(k) in (None, "", [], {}):
                continue
            if k == "criticality":
                old = str(prev.get(k) or "medium").lower()
                new = str(nxt.get(k) or "medium").lower()
                if crit_rank.get(new, 0) >= crit_rank.get(old, 0):
                    prev[k] = nxt[k]
                continue
            if not prev.get(k):
                prev[k] = nxt[k]

    for f in findings:
        aid = f.get("asset_id") or ""
        if aid not in by_id:
            by_id[aid] = dict(f)
            continue
        prev = by_id[aid]
        merged_algs = sorted(set(prev.get("algorithms", [])) | set(f.get("algorithms", [])))
        prev["algorithms"] = merged_algs
        ev = dict(prev.get("evidence") or {})
        ev.update(f.get("evidence") or {})
        prev["evidence"] = _redact_secrets(ev) if isinstance(ev, dict) else {}
        _keep_meta(prev, f)
        by_id[aid] = prev
    return list(by_id.values())


def write_jsonl(path: Path, findings: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    from pqdisco.schema import dumps_jsonl
    from pqdisco.storage import write_text

    write_text(path, dumps_jsonl(findings))
