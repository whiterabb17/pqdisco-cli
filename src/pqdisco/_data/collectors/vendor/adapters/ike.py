"""Normalise vendor IKE/IPsec algorithm names (AES-GCM-256, SHA384, DH group 19 ...) to scoring tokens."""

from __future__ import annotations

import re
from typing import Any, Iterable

from pqdisco.artifacts import ike_proposal_tokens


def _flatten(values: Iterable[Any]) -> Iterable[Any]:
    for v in values:
        if isinstance(v, (list, tuple, set)):
            yield from _flatten(v)
        elif v is not None and v != "":
            yield v


# Vendor names without a key size mean 128-bit AES (FMC / ASA / IOS-XE: "AES", "AES-GCM", "aes-cbc").
_AES_128_BARE = frozenset({"aes", "aes_gcm", "aes_cbc"})


def _normalise(v: Any) -> str:
    if isinstance(v, int) or str(v).strip().isdigit():
        return f"dh{v}"
    s = re.sub(r"[\s\-]+", "_", str(v).strip().lower())
    if "gmac" in s:
        return ""  # AES-GMAC is integrity-only (no encryption); NULL encryption is reported separately
    if s in _AES_128_BARE:
        return "aes_128"
    return re.sub(r"sha_(1|256|384|512)(?![0-9])", r"sha\1", s)


def ike_tokens(*values: Any) -> list[str]:
    """Tokens for algorithm names or bare DH group numbers; NULL and AES-GMAC yield nothing."""
    out: list[str] = []
    for v in _flatten(values):
        s = _normalise(v)
        if not s:
            continue
        for tok in ike_proposal_tokens(s):
            if tok not in out:
                out.append(tok)
    return out
