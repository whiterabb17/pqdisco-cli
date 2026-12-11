"""Vendor / platform version parsing and ``version_gates`` evaluation (stdlib only).

Handles the version spellings network vendors actually ship:
``9.18(3)24`` (ASA interim), ``22.0 MR2`` / ``21.5.0 GA-Build169`` (SFOS),
``7.6.1 build3410`` (FortiOS), ``17.9.4a`` (IOS XE), ``OpenSSL 3.0.13 30 Jan 2024``.
"""

from __future__ import annotations

import re
from typing import Any

_BUILD_RE = re.compile(r"(?:ga-?)?build\s*\d+|\bb\d{3,}\b", re.I)
_MR_RE = re.compile(r"\s*\bmr-?(\d+)", re.I)
_PAREN_RE = re.compile(r"\((\d+)\)")
_NUM_RE = re.compile(r"\d+(?:\.\d+)*")


def parse_version(value: Any) -> tuple[int, ...] | None:
    """Numeric version tuple, or None when no version number is present."""
    s = str(value or "").strip()
    if not s:
        return None
    s = _BUILD_RE.sub(" ", s)
    s = _MR_RE.sub(r".\1", s)
    s = _PAREN_RE.sub(r".\1.", s)
    m = _NUM_RE.search(s)
    if not m:
        return None
    parts = [int(p) for p in m.group(0).split(".") if p != ""]
    return tuple(parts) if parts else None


def compare_versions(a: Any, b: Any) -> int:
    """-1 / 0 / 1 comparing ``a`` with ``b``; missing components count as 0 (9.18 == 9.18.0)."""
    ta, tb = parse_version(a), parse_version(b)
    if ta is None or tb is None:
        raise ValueError(f"unparseable version: {a!r} vs {b!r}")
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return (ta > tb) - (ta < tb)


def gate_spec(name: str, raw: Any) -> dict[str, Any]:
    """Normalize a gate: dict form, or the legacy ``name: "9.18"`` string form."""
    if isinstance(raw, dict):
        spec = dict(raw)
    else:
        spec = {"min": str(raw)}
    spec["gate"] = name
    spec["products"] = [str(p).lower() for p in spec.get("products") or ["*"]]
    return spec


def gate_applies(spec: dict[str, Any], product: str) -> bool:
    prods = spec["products"]
    if "*" in prods:
        return True
    p = (product or "").lower()
    return bool(p) and any(x == p or re.search(rf"(?<![a-z0-9]){re.escape(x)}(?![a-z0-9])", p) for x in prods)


def evaluate_gates(gates: dict[str, Any] | None, product: str, version: str) -> list[dict[str, Any]]:
    """Every applicable gate with ``met`` True/False (None when the version is unknown)."""
    out: list[dict[str, Any]] = []
    have = parse_version(version)
    for name, raw in (gates or {}).items():
        spec = gate_spec(name, raw)
        if not spec.get("min") or not gate_applies(spec, product):
            continue
        if have is not None and spec.get("below") and compare_versions(version, spec["below"]) >= 0:
            continue  # gate belongs to an older train (e.g. ASA 9.x gates do not apply to 10.x)
        met = None if have is None else compare_versions(version, spec["min"]) >= 0
        out.append(
            {
                "gate": name,
                "product": product,
                "required": str(spec["min"]),
                "current": version or "",
                "met": met,
                "kind": spec.get("kind", "capability"),
                "unlocks": spec.get("unlocks", ""),
            }
        )
    out.sort(key=lambda g: parse_version(g["required"]) or (0,))
    return out


def primary_gate(results: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Next unmet gate (lowest requirement first); else the highest met gate; else unknown."""
    if not results:
        return None
    unmet = [g for g in results if g["met"] is False]
    if unmet:
        return unmet[0]
    met = [g for g in results if g["met"] is True]
    return met[-1] if met else results[0]
