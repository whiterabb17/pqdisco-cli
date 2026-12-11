"""Cisco IOS-XE RESTCONF (RFC 8040) — read-only GETs with ``Accept: application/yang-data+json``.

Reads ``native/version`` (train) plus device-hardware oper data (full software version),
``native/crypto/Cisco-IOS-XE-crypto:ikev2/proposal`` (augmenting module must be named in the path) and
``native/ip/ssh``. HTTP Basic per request: there is no session to revoke.
"""

from __future__ import annotations

import base64
import re
from typing import Any

from .ike import ike_tokens
from .transport import Request, api_path, api_port, auth_request, env, failure, json_body, tls_mode

ACCEPT = "application/yang-data+json"
VERSION_PATH = "/restconf/data/Cisco-IOS-XE-native:native/version"
SYSTEM_PATH = ("/restconf/data/Cisco-IOS-XE-device-hardware-oper:device-hardware-data/"
               "device-hardware/device-system-data")
IKEV2_PATH = "/restconf/data/Cisco-IOS-XE-native:native/crypto/Cisco-IOS-XE-crypto:ikev2/proposal"
SSH_PATH = "/restconf/data/Cisco-IOS-XE-native:native/ip/ssh"

_GROUP_WORDS = {
    "one": 1, "two": 2, "five": 5, "fourteen": 14, "fifteen": 15, "sixteen": 16, "nineteen": 19,
    "twenty": 20, "twenty-one": 21, "twenty-four": 24, "thirty-one": 31,
}
_SW_VERSION = re.compile(r"Version\s+(\d+)\.(\d+)\.(\d+)([a-z]*)", re.I)


def _unwrap(body: Any) -> Any:
    """RESTCONF wraps the target node as ``{"module:node": value}``."""
    if isinstance(body, dict) and len(body) == 1:
        return next(iter(body.values()))
    return body


def _leaf_names(node: Any) -> list[str]:
    """Names of set empty-leafs / list values: {"aes-cbc-256": [null]} -> ["aes-cbc-256"]."""
    if isinstance(node, dict):
        return [str(k).split(":")[-1] for k in node]
    if isinstance(node, list):
        return [str(v) for v in node if isinstance(v, (str, int))]
    if isinstance(node, str):
        return node.split()
    return []


def _software_version(text: str) -> str | None:
    m = _SW_VERSION.search(text or "")
    return f"{int(m.group(1))}.{int(m.group(2))}.{int(m.group(3))}{m.group(4)}" if m else None


def _proposals(body: Any) -> tuple[list[dict[str, Any]], list[str]]:
    node = _unwrap(body)
    rows: list[dict[str, Any]] = []
    for p in node if isinstance(node, list) else [node] if isinstance(node, dict) else []:
        if not isinstance(p, dict):
            continue
        groups = [_GROUP_WORDS.get(g, g) for g in _leaf_names(p.get("group"))]
        rows.append({
            "name": p.get("name"),
            "encryption": _leaf_names(p.get("encryption")),
            "integrity": _leaf_names(p.get("integrity")),
            "prf": _leaf_names(p.get("prf")),
            "dh_groups": groups,
        })
    tokens = ike_tokens([[r["encryption"], r["integrity"], r["prf"], r["dh_groups"]] for r in rows])
    return rows, (["IKEv2"] if rows else []) + tokens


def _ssh(body: Any) -> tuple[dict[str, Any], list[str]]:
    node = _unwrap(body) if isinstance(body, dict) else {}
    node = node if isinstance(node, dict) else {}
    algo = ((node.get("server") or {}).get("algorithm") or {}) if isinstance(node.get("server"), dict) else {}
    out = {k: _leaf_names(algo.get(k)) for k in ("encryption", "kex", "mac", "hostkey") if algo.get(k)}
    if node.get("version") is not None:
        out["version"] = node["version"]
    tokens = [a for k in ("kex", "encryption", "mac", "hostkey") for a in out.get(k, [])]
    if str(node.get("version")) == "1":
        tokens.append("ssh_v1")
    return out, tokens


def restconf_status(entry: dict[str, Any], request: Request | None = None) -> dict[str, Any]:
    request = request or auth_request
    user = str(entry.get("username") or "")
    password = env(entry.get("credential_env"))
    if not user or not password:
        return {"error": "username / credential_env not set"}
    port = api_port(entry, 443)
    basic = base64.b64encode(f"{user}:{password}".encode()).decode()
    hdrs = {"Authorization": f"Basic {basic}", "Accept": ACCEPT}
    out: dict[str, Any] = {"endpoint": "IOS-XE RESTCONF", "tls": tls_mode(entry) or "refused",
                           "session": {"stateless": True}}

    def get(path: str) -> dict[str, Any]:
        return request(entry, "GET", port, api_path(entry, path), hdrs)

    vres = get(VERSION_PATH)
    train = _unwrap(json_body(vres)) if vres.get("ok") else None
    if isinstance(train, (str, int, float)) and str(train):
        out["train"] = str(train)
    sres = get(SYSTEM_PATH)
    system = _unwrap(json_body(sres)) if sres.get("ok") else None
    sw = str(system.get("software-version") or "") if isinstance(system, dict) else ""
    full = _software_version(sw)
    if full:
        out["version"] = full
    elif out.get("train"):
        out["version"] = out["train"]
    else:
        out["error"] = failure(vres, "native/version")
        return out

    ires = get(IKEV2_PATH)
    if ires.get("ok"):
        rows, tokens = _proposals(json_body(ires))
        out["ike"] = {"scope": "IOS-XE IKEv2 proposals", "ikev2_proposals": rows[:25]}
        out["algorithms"] = tokens
    else:
        out["ike"] = {"unavailable": failure(ires, "crypto/ikev2/proposal")}
    hres = get(SSH_PATH)
    if hres.get("ok"):
        ssh, tokens = _ssh(json_body(hres))
        out["ssh"] = ssh
        out["algorithms"] = [*out.get("algorithms", []), *(t for t in tokens if t not in out.get("algorithms", []))]
    else:
        out["ssh"] = {"unavailable": failure(hres, "ip/ssh")}
    return out
