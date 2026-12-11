"""Small text helpers shared by core exporters and plugins (stable plugin API)."""

from __future__ import annotations

from typing import Any

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_cell(value: Any) -> str:
    """Stringify for CSV/XLSX and neutralise spreadsheet formula injection."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_PREFIXES) else text


def norm_vendor_key(name: str) -> str:
    """Canonical vendor key used to join findings, profile vendors, and roadmap rules."""
    n = (name or "").strip().lower().replace(" ", "_").replace("-", "_")
    if not n:
        return "unknown"
    if "ubiquiti" in n or n == "unifi":
        return "unifi"
    if "palo_alto" in n or "paloalto" in n or n.startswith("pan_os") or n == "panos":
        return "palo_alto"
    for cand in ("microsoft", "cisco", "sophos", "acronis", "unifi", "fortinet"):
        if cand in n:
            return cand
    return n
