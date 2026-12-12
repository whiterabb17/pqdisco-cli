"""Header-only crypto artifact inventory: SSH / PGP public keys, PEM/DER/PFX files, Authenticode.

Stdlib-only at import time (shipped in the offline Linux agent bundle alongside certinfo).
Private-key files are recognised by their PEM armor label (or PKCS#12 container shape)
and recorded as presence only — key bodies are never decoded, parsed or stored.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pqdisco import certinfo
from pqdisco.schema import make_finding

# ---------------------------------------------------------------------------
# OpenSSH public keys (authorized_keys / *.pub / known_hosts style lines)
# ---------------------------------------------------------------------------

_SSH_CURVES = {"nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521"}
_SSH_LINE_RE = re.compile(
    r"(?:^|\s)((?:sk-)?(?:ssh|ecdsa)-[\w@.\-]+)\s+(AAAA[0-9A-Za-z+/=]+)", re.M
)


def _ssh_string(blob: bytes, off: int) -> tuple[bytes, int]:
    if off + 4 > len(blob):
        raise ValueError("truncated")
    (n,) = struct.unpack(">I", blob[off : off + 4])
    end = off + 4 + n
    if end > len(blob):
        raise ValueError("truncated")
    return blob[off + 4 : end], end


def _mpint_bits(raw: bytes) -> int:
    return int.from_bytes(raw, "big").bit_length()


def ssh_pubkey_info(key_type: str, b64: str) -> dict[str, Any]:
    """Decode an OpenSSH public key blob: ``{type, key_algorithm, key_size, curve, token, cert}``."""
    info: dict[str, Any] = {"type": key_type, "key_algorithm": "unknown", "key_size": None, "curve": None}
    try:
        blob = base64.b64decode(b64 + "=" * (-len(b64) % 4))
        inner, off = _ssh_string(blob, 0)
        kt = inner.decode("ascii", "replace")
        info["cert"] = "-cert-v01@openssh.com" in kt
        if info["cert"]:
            _, off = _ssh_string(blob, off)  # nonce
        base = kt.replace("-cert-v01@openssh.com", "")
        if base == "ssh-rsa":
            _, off = _ssh_string(blob, off)  # e
            n, off = _ssh_string(blob, off)
            info.update(key_algorithm="RSA", key_size=_mpint_bits(n))
        elif base == "ssh-dss":
            p, off = _ssh_string(blob, off)
            info.update(key_algorithm="DSA", key_size=_mpint_bits(p))
        elif base.startswith(("ecdsa-sha2-", "sk-ecdsa-sha2-")):
            curve = base.rsplit("-", 1)[-1].split("@", 1)[0]
            info.update(key_algorithm="EC", curve=_SSH_CURVES.get(curve, curve))
            info["key_size"] = {"P-256": 256, "P-384": 384, "P-521": 521}.get(info["curve"])
        elif base.startswith(("ssh-ed25519", "sk-ssh-ed25519")):
            info.update(key_algorithm="Ed25519", key_size=256)
        elif base.startswith("ssh-ed448"):
            info.update(key_algorithm="Ed448", key_size=456)
        info["sha256"] = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    except Exception as exc:  # noqa: BLE001
        info["parse_error"] = str(exc)[:120]
    info["token"] = certinfo.key_token(info)
    return info


def parse_ssh_pubkeys(text: str, *, limit: int = 500) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in _SSH_LINE_RE.finditer(text):
        out.append(ssh_pubkey_info(m.group(1), m.group(2)))
        if len(out) >= limit:
            break
    return out


def ssh_key_tokens(info: dict[str, Any]) -> list[str]:
    toks = [str(info.get("type") or "ssh_key")]
    tok = info.get("token")
    if tok and tok != "unknown" and tok not in toks:
        toks.append(tok)
    return toks


# ---------------------------------------------------------------------------
# OpenPGP public keys (RFC 4880 / 9580) — package-signing keyrings
# ---------------------------------------------------------------------------

_PGP_ALGOS = {1: "RSA", 2: "RSA", 3: "RSA", 16: "ElGamal", 17: "DSA", 18: "ECDH", 19: "ECDSA", 22: "EdDSA",
              25: "X25519", 27: "Ed25519", 28: "X448", 29: "Ed448"}
_PGP_CURVE_OIDS = {
    "2a8648ce3d030107": "P-256",
    "2b81040022": "P-384",
    "2b81040023": "P-521",
    "2b06010401da470f01": "Ed25519",
    "2b060104019755010501": "Curve25519",
    "2b2403030208010107": "brainpoolP256r1",
    "2b240303020801010b": "brainpoolP384r1",
}
_ARMOR_RE = re.compile(
    rb"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----", re.S
)


def _dearmor(data: bytes) -> list[bytes]:
    blocks = []
    for m in _ARMOR_RE.finditer(data):
        body = m.group(1).replace(b"\r", b"")
        parts = body.split(b"\n\n", 1)
        b64 = parts[1] if len(parts) == 2 else parts[0]
        lines = [ln.strip() for ln in b64.split(b"\n") if ln.strip() and not ln.strip().startswith(b"=")]
        try:
            blocks.append(base64.b64decode(b"".join(lines)))
        except Exception:  # noqa: BLE001
            continue
    return blocks


def _pgp_packets(data: bytes) -> Iterable[tuple[int, bytes]]:
    off, n = 0, len(data)
    while off < n:
        hdr = data[off]
        if not hdr & 0x80:
            return
        if hdr & 0x40:
            tag = hdr & 0x3F
            o1 = data[off + 1] if off + 1 < n else 0
            if o1 < 192:
                length, off = o1, off + 2
            elif o1 < 224:
                length, off = ((o1 - 192) << 8) + data[off + 2] + 192, off + 3
            elif o1 == 255:
                length, off = struct.unpack(">I", data[off + 2 : off + 6])[0], off + 6
            else:
                return  # partial lengths never occur for key packets
        else:
            tag, lt = (hdr >> 2) & 0x0F, hdr & 0x03
            if lt == 3:
                length, off = n - off - 1, off + 1
            else:
                size = (1, 2, 4)[lt]
                length = int.from_bytes(data[off + 1 : off + 1 + size], "big")
                off = off + 1 + size
        yield tag, data[off : off + length]
        off += length


def _pgp_key(body: bytes, *, primary: bool) -> dict[str, Any] | None:
    if len(body) < 8:
        return None
    ver = body[0]
    if ver == 3:
        created, algo, mat = body[1:5], body[7], body[8:]
    elif ver in (4, 5, 6):
        created, algo = body[1:5], body[5]
        mat = body[10:] if ver in (5, 6) else body[6:]
    else:
        return None
    alg = _PGP_ALGOS.get(algo, f"algo-{algo}")
    key: dict[str, Any] = {"primary": primary, "version": ver, "pgp_algorithm": alg,
                           "created": int.from_bytes(created, "big"), "key_size": None, "curve": None}
    try:
        if alg in ("RSA", "DSA", "ElGamal"):
            key["key_size"] = struct.unpack(">H", mat[:2])[0]
        elif alg in ("ECDH", "ECDSA", "EdDSA"):
            oid = mat[1 : 1 + mat[0]].hex()
            key["curve"] = _PGP_CURVE_OIDS.get(oid, oid)
        elif alg in ("Ed25519", "X25519"):
            key["key_size"] = 256
    except Exception:  # noqa: BLE001
        pass
    if ver == 4:
        fp = hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).hexdigest()  # noqa: S324 — v4 fingerprint
        key["fingerprint"], key["key_id"] = fp.upper(), fp[-16:].upper()
    alg_for_token = {"RSA": "RSA", "DSA": "DSA", "ECDSA": "EC", "ECDH": "EC"}.get(alg, alg)
    if alg == "EdDSA":
        alg_for_token = "Ed25519" if key["curve"] == "Ed25519" else alg
    key["token"] = certinfo.key_token({"key_algorithm": alg_for_token, "key_size": key["key_size"],
                                       "curve": key["curve"] if key["curve"] in ("P-256", "P-384", "P-521") else None})
    if alg_for_token == "EC" and key["curve"] in ("P-256", "P-384", "P-521"):
        key["token"] = key["curve"]
    return key


def pgp_key_info(data: bytes) -> list[dict[str, Any]]:
    """Public-key and public-subkey packets from armored or binary OpenPGP data."""
    blobs = _dearmor(data) if b"-----BEGIN PGP" in data else [data]
    keys: list[dict[str, Any]] = []
    uid = ""
    for blob in blobs:
        try:
            for tag, body in _pgp_packets(blob):
                if tag in (6, 14):
                    k = _pgp_key(body, primary=tag == 6)
                    if k:
                        keys.append(k)
                elif tag == 13 and not uid:
                    uid = body.decode("utf-8", "replace")[:160]
        except (IndexError, ValueError, struct.error):
            continue  # truncated / malformed keyring: keep keys parsed so far
    for k in keys:
        if k["primary"] and uid:
            k["uid"] = uid
    return keys


# ---------------------------------------------------------------------------
# File classification (header-only)
# ---------------------------------------------------------------------------

CANDIDATE_EXTS = {
    ".pem", ".crt", ".cer", ".der", ".p7b", ".p7c", ".pfx", ".p12", ".key", ".pub", ".asc", ".gpg", ".csr",
    ".req", ".jks", ".keystore",
}
AUTHENTICODE_EXTS = {".exe", ".dll", ".msi", ".sys", ".ps1", ".psm1", ".cat", ".cab", ".msix", ".appx"}
_PRIV_LABEL_RE = re.compile(rb"-----BEGIN ((?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY)-----")
_PUB_LABEL_RE = re.compile(rb"-----BEGIN (PUBLIC KEY|RSA PUBLIC KEY)-----(.+?)-----END \1-----", re.S)
_CSR_RE = re.compile(rb"-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----(.+?)-----END (?:NEW )?CERTIFICATE REQUEST-----",
                     re.S)
PEEK_BYTES = 4096
MAX_READ_BYTES = 2 * 1024 * 1024


def _looks_pkcs12(head: bytes, ext: str) -> bool:
    if ext in (".pfx", ".p12"):
        return True
    # PFX ::= SEQUENCE { version INTEGER (3), authSafe ContentInfo(pkcs7-data) ... }
    return head[:1] == b"\x30" and b"\x02\x01\x03\x30" in head[:12] and b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01" in head[:40]


def _describe_spki(der: bytes) -> dict[str, Any]:
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
        from cryptography.hazmat.primitives.serialization import load_der_public_key

        pub = load_der_public_key(der)
        if isinstance(pub, rsa.RSAPublicKey):
            return {"key_algorithm": "RSA", "key_size": pub.key_size}
        if isinstance(pub, ec.EllipticCurvePublicKey):
            return {"key_algorithm": "EC", "key_size": pub.key_size, "curve": pub.curve.name}
        if isinstance(pub, ed25519.Ed25519PublicKey):
            return {"key_algorithm": "Ed25519", "key_size": 256}
    except Exception:  # noqa: BLE001
        pass
    return {"key_algorithm": "unknown"}


def _describe_csr(der: bytes) -> dict[str, Any]:
    try:
        from cryptography import x509

        csr = x509.load_der_x509_csr(der)
        d = _describe_spki(csr.public_key_bytes()) if hasattr(csr, "public_key_bytes") else {}
        if not d or d.get("key_algorithm") == "unknown":
            from cryptography.hazmat.primitives import serialization

            d = _describe_spki(csr.public_key().public_bytes(serialization.Encoding.DER,
                                                             serialization.PublicFormat.SubjectPublicKeyInfo))
        d["subject"] = csr.subject.rfc4514_string()
        oid = csr.signature_algorithm_oid
        d["signature_algorithm"] = certinfo.PQ_OIDS.get(oid.dotted_string) or getattr(oid, "_name", oid.dotted_string)
        return d
    except Exception:  # noqa: BLE001
        return {"key_algorithm": "unknown"}


def classify_file(path: str | Path) -> dict[str, Any] | None:
    """Classify one file by header. Returns ``None`` when it is not a crypto artifact."""
    p = Path(path)
    ext = p.suffix.lower()
    try:
        with p.open("rb") as fh:
            head = fh.read(PEEK_BYTES)
            if not head:
                return None
            if head.startswith(b"MZ") or ext in AUTHENTICODE_EXTS:
                return {"kind": "authenticode_candidate", "path": str(p)} if ext in AUTHENTICODE_EXTS else None
            m = _PRIV_LABEL_RE.search(head)
            if m and b"CERTIFICATE" not in head[: m.start()]:
                label = m.group(1).decode()
                encrypted = "ENCRYPTED" in label or b"Proc-Type: 4,ENCRYPTED" in head
                return {"kind": "private_key", "path": str(p), "label": label, "encrypted": encrypted,
                        "key_algorithm": label.split()[0] if label.split()[0] in ("RSA", "EC", "DSA") else "unknown"}
            if _looks_pkcs12(head, ext):
                return {"kind": "pkcs12", "path": str(p)}
            data = head + fh.read(MAX_READ_BYTES - len(head))
    except OSError:
        return None

    if b"-----BEGIN PGP PUBLIC KEY BLOCK-----" in data or ext in (".gpg",) and data[:1] in (b"\x99", b"\x98", b"\xc6"):
        keys = pgp_key_info(data)
        return {"kind": "pgp", "path": str(p), "keys": keys} if keys else None
    certs = certinfo.split_pem_bundle(data) if b"-----BEGIN" in data else []
    has_private = bool(_PRIV_LABEL_RE.search(data))
    if certs:
        return {"kind": "certificates", "path": str(p), "ders": certs, "contains_private_key": has_private}
    csr = _CSR_RE.search(data)
    if csr:
        try:
            der = base64.b64decode(b"".join(csr.group(1).split()))
            return {"kind": "csr", "path": str(p), **_describe_csr(der)}
        except Exception:  # noqa: BLE001
            return None
    pub = _PUB_LABEL_RE.search(data)
    if pub:
        try:
            der = base64.b64decode(b"".join(pub.group(2).split()))
        except Exception:  # noqa: BLE001
            der = b""
        if pub.group(1) == b"RSA PUBLIC KEY":
            return {"kind": "public_key", "path": str(p), "key_algorithm": "RSA", "key_size": None}
        return {"kind": "public_key", "path": str(p), **_describe_spki(der)}
    text = data[:65536].decode("utf-8", "replace")
    ssh = parse_ssh_pubkeys(text, limit=200)
    if ssh:
        return {"kind": "ssh_public_keys", "path": str(p), "keys": ssh}
    if has_private:
        return {"kind": "private_key", "path": str(p), "label": "PRIVATE KEY", "encrypted": False,
                "key_algorithm": "unknown"}
    if data[:1] == b"\x30" and ext in (".der", ".cer", ".crt"):
        d = certinfo.describe_der(data)
        if not d.get("parse_error"):
            return {"kind": "certificates", "path": str(p), "ders": [data], "contains_private_key": False}
    return None


def iter_candidate_files(paths: Iterable[str], *, max_files: int = 5000) -> Iterable[Path]:
    seen = 0
    for root in paths:
        rp = Path(os.path.expandvars(os.path.expanduser(str(root))))
        if rp.is_file():
            seen += 1
            yield rp
            continue
        if not rp.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(rp):
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__", "$Recycle.Bin")]
            for name in filenames:
                ext = os.path.splitext(name)[1].lower()
                if ext not in CANDIDATE_EXTS and ext not in AUTHENTICODE_EXTS and name not in (
                    "authorized_keys",
                    "known_hosts",
                ):
                    continue
                seen += 1
                if seen > max_files:
                    return
                yield Path(dirpath) / name


BUNDLE_SUMMARY_THRESHOLD = 10


def artifact_findings(host: str, cls: dict[str, Any], *, collector: str) -> list[dict[str, Any]]:
    """Turn one classified file into findings (never includes key bodies)."""
    path = cls["path"]
    kind = cls["kind"]
    out: list[dict[str, Any]] = []
    if kind == "certificates":
        descs = [certinfo.describe_der(d) for d in cls["ders"]]
        if len(descs) > BUNDLE_SUMMARY_THRESHOLD:
            out.append(make_finding(
                host=host, surface="cert", algorithms=["cert_bundle"],
                evidence={"path": path, "cert_count": len(descs), "by_key": certinfo.token_counts(descs),
                          "cert_role": "bundle", "contains_private_key": cls.get("contains_private_key", False)},
                collector=collector, key=f"bundle:{path}", confidence=0.85,
            ))
            return out
        for d in descs:
            role = certinfo.cert_role(d)
            ev = {**certinfo.compact(d), "path": path, "cert_role": role,
                  "contains_private_key": cls.get("contains_private_key", False)}
            if d.get("code_signing"):
                ev["signing_kind"] = "code_signing"
            out.append(make_finding(
                host=host, surface="cert", algorithms=certinfo.cert_tokens(d), evidence=ev,
                collector=collector, key=f"cert:{str(d.get('sha256', ''))[:16]}", confidence=0.9,
            ))
    elif kind == "private_key":
        algs = ["private_key_file"]
        if cls.get("key_algorithm") not in (None, "unknown"):
            algs.append(str(cls["key_algorithm"]))
        algs.append("private_key_encrypted" if cls.get("encrypted") else "private_key_unencrypted")
        out.append(make_finding(
            host=host, surface="cert", algorithms=algs,
            evidence={"path": path, "pem_label": cls.get("label"), "encrypted": bool(cls.get("encrypted")),
                      "note": "Presence only — key material was not read or exported"},
            collector=collector, key=f"privkey:{path}", confidence=0.8,
        ))
    elif kind == "pkcs12":
        out.append(make_finding(
            host=host, surface="cert", algorithms=["pkcs12_container"],
            evidence={"path": path, "note": "PKCS#12 container present; not opened (password-protected key store)"},
            collector=collector, key=f"pfx:{path}", confidence=0.7,
        ))
    elif kind == "csr":
        d = {k: cls.get(k) for k in ("key_algorithm", "key_size", "curve", "subject", "signature_algorithm")}
        out.append(make_finding(
            host=host, surface="cert", algorithms=certinfo.cert_tokens(d),
            evidence={**{k: v for k, v in d.items() if v}, "path": path, "cert_role": "csr"},
            collector=collector, key=f"csr:{path}", confidence=0.85,
        ))
    elif kind == "public_key":
        d = {k: cls.get(k) for k in ("key_algorithm", "key_size", "curve")}
        out.append(make_finding(
            host=host, surface="cert", algorithms=[certinfo.key_token(d), "public_key_file"],
            evidence={**{k: v for k, v in d.items() if v}, "path": path},
            collector=collector, key=f"pubkey:{path}", confidence=0.8,
        ))
    elif kind == "ssh_public_keys":
        for i, k in enumerate(cls["keys"]):
            out.append(make_finding(
                host=host, surface="ssh", algorithms=ssh_key_tokens(k),
                evidence={"path": path, "line": i, **{x: k[x] for x in ("key_size", "curve", "sha256", "cert")
                                                       if k.get(x) not in (None, "")}},
                collector=collector, key=f"{path}:{i}" if len(cls["keys"]) > 1 else path, confidence=0.9,
            ))
    elif kind == "pgp":
        out.extend(pgp_findings(host, cls["keys"], path=path, collector=collector))
    return out


def pgp_findings(host: str, keys: list[dict[str, Any]], *, path: str, collector: str,
                 signing_kind: str = "pgp") -> list[dict[str, Any]]:
    out = []
    primaries = [k for k in keys if k.get("primary")] or keys[:1]
    for k in primaries:
        subs = [s for s in keys if not s.get("primary")]
        algs = [k["token"]] + sorted({s["token"] for s in subs if s.get("token") and s["token"] != k["token"]})
        out.append(make_finding(
            host=host, surface="cert", algorithms=[a for a in algs if a and a != "unknown"] or ["pgp_key"],
            evidence={"path": path, "signing_kind": signing_kind, "pgp_algorithm": k.get("pgp_algorithm"),
                      "key_size": k.get("key_size"), "curve": k.get("curve"), "key_id": k.get("key_id"),
                      "fingerprint": k.get("fingerprint"), "uid": k.get("uid"), "subkeys": len(subs)},
            collector=collector, key=f"pgp:{k.get('fingerprint') or path}", confidence=0.9,
        ))
    return out


# ---------------------------------------------------------------------------
# Authenticode (Windows: Get-AuthenticodeSignature) — grouped per signer
# ---------------------------------------------------------------------------

_AUTHENTICODE_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$paths = Get-Content -Raw -LiteralPath $args[0] | ConvertFrom-Json
$out = foreach ($p in $paths) {
  $s = Get-AuthenticodeSignature -LiteralPath $p
  if (-not $s) { continue }
  $c = $s.SignerCertificate
  [pscustomobject]@{
    path = $p; status = "$($s.Status)"; signature_type = "$($s.SignatureType)"
    timestamped = [bool]$s.TimeStamperCertificate
    der = if ($c) { [Convert]::ToBase64String($c.RawData) } else { $null }
  }
}
@($out) | ConvertTo-Json -Depth 3 -Compress
"""


def run_authenticode(files: list[str], *, timeout: int = 300) -> list[dict[str, Any]]:
    if os.name != "nt" or not files:
        return []
    with tempfile.TemporaryDirectory() as td:
        lst = Path(td) / "paths.json"
        lst.write_text(json.dumps(files), encoding="utf-8")
        script = Path(td) / "auth.ps1"
        script.write_text(_AUTHENTICODE_PS, encoding="utf-8")
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script),
                 str(lst)],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return []
    try:
        data = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else [data]


def authenticode_findings(host: str, results: list[dict[str, Any]], *, collector: str) -> list[dict[str, Any]]:
    """One finding per signing certificate (+ one summary for unsigned / invalid files)."""
    by_signer: dict[str, dict[str, Any]] = {}
    unsigned: list[str] = []
    invalid: list[dict[str, str]] = []
    for r in results:
        status = str(r.get("status") or "")
        path = str(r.get("path") or "")
        if status == "NotSigned" or not r.get("der"):
            unsigned.append(path)
            continue
        if status != "Valid":
            invalid.append({"path": path, "status": status})
        try:
            der = base64.b64decode(r["der"])
        except Exception:  # noqa: BLE001
            continue
        sha = hashlib.sha256(der).hexdigest()
        g = by_signer.setdefault(sha, {"der": der, "files": [], "timestamped": 0, "statuses": {}})
        g["files"].append(path)
        g["timestamped"] += 1 if r.get("timestamped") else 0
        g["statuses"][status] = g["statuses"].get(status, 0) + 1
    out = []
    for sha, g in by_signer.items():
        d = certinfo.describe_der(g["der"])
        out.append(make_finding(
            host=host, surface="cert", algorithms=certinfo.cert_tokens(d),
            evidence={**certinfo.compact(d), "cert_role": "code_signing", "signing_kind": "authenticode",
                      "file_count": len(g["files"]), "sample_files": g["files"][:10],
                      "timestamped_count": g["timestamped"], "statuses": g["statuses"]},
            collector=collector, key=f"authenticode:{sha[:16]}", confidence=0.9,
        ))
    if unsigned or invalid:
        out.append(make_finding(
            host=host, surface="cert", algorithms=["authenticode_unsigned" if unsigned else "authenticode_invalid"],
            evidence={"unsigned_count": len(unsigned), "unsigned_sample": unsigned[:20],
                      "invalid": invalid[:20], "signing_kind": "authenticode"},
            collector=collector, key="authenticode:unsigned", confidence=0.85,
        ))
    return out


def scan_paths(
    host: str,
    paths: Iterable[str],
    *,
    collector: str = "artifact_scan",
    max_files: int = 5000,
    authenticode: Callable[[list[str]], list[dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    """Header-only scan of ``scan_paths``; Authenticode on Windows executables/installers."""
    findings: list[dict[str, Any]] = []
    signed_candidates: list[str] = []
    by_asset: dict[str, dict[str, Any]] = {}
    for f in iter_candidate_files(paths, max_files=max_files):
        try:
            cls = classify_file(f)
            if not cls:
                continue
            if cls["kind"] == "authenticode_candidate":
                signed_candidates.append(cls["path"])
                continue
            produced = artifact_findings(host, cls, collector=collector)
        except Exception:  # noqa: BLE001 — one malformed file must not abort the scan
            continue
        for finding in produced:
            prior = by_asset.get(finding["asset_id"])
            if prior is None:
                by_asset[finding["asset_id"]] = finding
                findings.append(finding)
                continue
            pev, nev = prior["evidence"], finding["evidence"]
            also = pev.setdefault("also_at", [])
            if nev.get("path") and nev["path"] != pev.get("path") and len(also) < 20:
                also.append(nev["path"])
            if nev.get("contains_private_key"):
                pev["contains_private_key"] = True
    if signed_candidates:
        runner = authenticode or run_authenticode
        findings.extend(authenticode_findings(host, runner(signed_candidates[:2000]), collector=collector))
    return findings


# ---------------------------------------------------------------------------
# PQ signature / KEM availability (openssl list)
# ---------------------------------------------------------------------------

_PQ_ALG_PATTERNS = (
    (re.compile(r"\bML-?DSA-?(44|65|87)\b", re.I), lambda m: f"ML-DSA-{m.group(1)}"),
    (re.compile(r"\bmldsa(44|65|87)\b", re.I), lambda m: f"ML-DSA-{m.group(1)}"),
    (re.compile(r"\bML-?KEM-?(512|768|1024)\b", re.I), lambda m: f"ML-KEM-{m.group(1)}"),
    (re.compile(r"\bmlkem(512|768|1024)\b", re.I), lambda m: f"ML-KEM-{m.group(1)}"),
    (re.compile(r"\bSLH-?DSA\b|\bsphincs", re.I), lambda m: "SLH-DSA"),
    (re.compile(r"\b(?:HSS-?)?LMS\b", re.I), lambda m: "LMS"),
    (re.compile(r"\bXMSS(?:MT)?\b", re.I), lambda m: "XMSS"),
    (re.compile(r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b", re.I), lambda m: m.group(0)),
)


def parse_openssl_alg_list(text: str) -> list[str]:
    """PQ tokens advertised by ``openssl list -signature-algorithms`` / ``-kem-algorithms``."""
    found: list[str] = []
    for rx, fmt in _PQ_ALG_PATTERNS:
        for m in rx.finditer(text or ""):
            tok = fmt(m)
            if tok not in found:
                found.append(tok)
    return found


# --- IKE / IPsec ---------------------------------------------------------------------------------

_DH_GROUPS = {
    "1": "dh768", "2": "dh1024", "5": "modp1536", "14": "modp2048", "15": "modp3072", "16": "modp4096",
    "19": "P-256", "20": "P-384", "21": "P-521", "22": "IKE group 22", "23": "IKE group 23",
    "24": "IKE group 24", "31": "X25519", "32": "X448",
}
_MODP = {"768": "dh768", "1024": "dh1024", "1536": "modp1536", "2048": "modp2048", "3072": "modp3072",
         "4096": "modp4096", "6144": "modp6144", "8192": "modp8192"}
_IKE_TOKEN_RES: tuple = (
    (re.compile(r"modp_?(\d{3,4})"), lambda m: _MODP.get(m.group(1), "modp" + m.group(1))),
    (re.compile(r"(?<![a-z0-9])(?:dh|group|ke\d_?dh)_?(\d{1,2})(?![0-9])"), lambda m: _DH_GROUPS.get(m.group(1))),
    (re.compile(r"ecp_?(256|384|521)"), lambda m: "P-" + m.group(1)),
    (re.compile(r"(?:curve|x)_?25519"), lambda m: "X25519"),
    (re.compile(r"(?:curve|x)_?448"), lambda m: "X448"),
    (re.compile(r"ml_?kem_?(512|768|1024)"), lambda m: "ML-KEM-" + m.group(1)),
    (re.compile(r"aes[a-z_]*?(?:_?\d{1,2})?[-_]?(128|192|256)"), lambda m: "AES-" + m.group(1)),
    (re.compile(r"chacha20"), lambda m: "ChaCha20-Poly1305"),
    (re.compile(r"3des|des3|des_ede3"), lambda m: "3DES"),
    (re.compile(r"(?<![a-z0-9_])des(?![a-z0-9_])|des_cbc"), lambda m: "DES"),
    (re.compile(r"sha2_?(256|384|512)|sha(256|384|512)"), lambda m: "SHA-" + (m.group(1) or m.group(2))),
    (re.compile(r"(?<![a-z0-9_])sha2(?![_0-9])"), lambda m: "SHA-256"),
    (re.compile(r"(?<![a-z0-9_])sha1?(?![0-9a-z_])|hmac_sha1"), lambda m: "HMAC-SHA1-96"),
    (re.compile(r"md5"), lambda m: "HMAC-MD5"),
)

_IKE_KEYS = {
    # strongSwan swanctl.conf / ipsec.conf
    "proposals": "ike", "esp_proposals": "esp", "ah_proposals": "esp", "ike": "ike", "esp": "esp",
    # Libreswan
    "phase2alg": "esp", "phase1alg": "ike",
}
_PPK_RE = re.compile(r"^\s*(ppk_id|ppk_required|ppk)\s*[=:]\s*(\S+)", re.I)
_CONN_RE = re.compile(r"^\s*(?:conn\s+(\S+)|(\S+)\s*\{)")


def ike_proposal_tokens(proposal: str) -> list[str]:
    """Normalized algorithm tokens for one IKE/ESP proposal string (strongSwan / Libreswan / Windows)."""
    s = (proposal or "").lower()
    out: list[str] = []
    for rx, fmt in _IKE_TOKEN_RES:
        for m in rx.finditer(s):
            tok = fmt(m)
            if tok and tok not in out:
                out.append(tok)
    return out


def parse_ike_config(text: str) -> dict[str, Any]:
    """Proposals, connection names and PPK use from strongSwan/Libreswan config text.

    Only ``proposals``/``ike``/``esp``/``phase2alg`` and ``ppk*`` lines are read; secrets are never touched.
    """
    proposals: list[dict[str, str]] = []
    conns: list[str] = []
    ppk = False
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        m = _CONN_RE.match(line)
        if m:
            name = m.group(1) or m.group(2)
            if name and name.lower() not in {"connections", "children", "secrets", "local", "remote", "pools",
                                             "authorities", "config", "%default", "setup"} \
                    and not name.lower().startswith(("local", "remote")) and name not in conns:
                conns.append(name)
            continue
        pm = _PPK_RE.match(line)
        if pm:
            val = pm.group(2).strip().lower()
            ppk = ppk or pm.group(1).lower() == "ppk_id" or val in {"yes", "insist", "propose", "permit", "true"}
            continue
        if "=" not in line:
            continue
        key, value = (x.strip() for x in line.split("=", 1))
        kind = _IKE_KEYS.get(key.lower())
        if kind and value:
            for prop in re.split(r"[,\s]+", value):
                prop = prop.strip().rstrip("!")
                if prop and len(proposals) < 50:
                    proposals.append({"kind": kind, "proposal": prop[:120]})
    tokens: list[str] = []
    for p in proposals:
        for t in ike_proposal_tokens(p["proposal"]):
            if t not in tokens:
                tokens.append(t)
    return {"proposals": proposals, "conns": conns[:50], "ppk": ppk, "tokens": tokens}


_MS_IPSEC = {
    "dhgroup1": "dh768", "group1": "dh768", "pfs1": "dh768",
    "dhgroup2": "dh1024", "group2": "dh1024", "pfs2": "dh1024",
    "dhgroup14": "modp2048", "dhgroup2048": "modp2048", "group14": "modp2048", "pfs14": "modp2048",
    "pfs2048": "modp2048", "pfsmm": "modp2048",
    "dhgroup24": "IKE group 24", "group24": "IKE group 24", "pfs24": "IKE group 24",
    "ecp256": "P-256", "ecp384": "P-384",
    "des": "DES", "des3": "3DES",
    "aes128": "AES-128", "gcmaes128": "AES-128", "aes192": "AES-192", "gcmaes192": "AES-192",
    "aes256": "AES-256", "gcmaes256": "AES-256",
    "md5": "HMAC-MD5", "md596": "HMAC-MD5", "sha1": "HMAC-SHA1-96", "sha196": "HMAC-SHA1-96", "sha256": "SHA-256",
    "sha256128": "SHA-256", "sha384": "SHA-384",
}


def ms_ipsec_tokens(values: Any) -> list[str]:
    """Tokens for Windows RRAS / Azure IPsec policy enum values (DHGroup14, GCMAES256, PFS24, SHA384...)."""
    out: list[str] = []
    for v in values:
        tok = _MS_IPSEC.get(re.sub(r"[^a-z0-9]", "", str(v or "").lower()))
        if tok and tok not in out:
            out.append(tok)
    return out


def parse_swanctl_sas(text: str) -> list[str]:
    """Algorithm tokens from ``swanctl --list-sas`` (negotiated, e.g. AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384)."""
    tokens: list[str] = []
    for line in (text or "").splitlines():
        if "/" in line and re.search(r"(AES|CHACHA|3DES|MODP|ECP|CURVE|ML_KEM|PRF_|HMAC)", line):
            for t in ike_proposal_tokens(line):
                if t not in tokens:
                    tokens.append(t)
    return tokens


# --- WireGuard -----------------------------------------------------------------------------------

# PSK rotation hint. The symmetric PSK is an interim control; age comes from the config file mtime.
WG_PSK_ROTATION_DAYS = 90


def _wireguard_rotation(path: Path) -> dict[str, Any]:
    """Config mtime and age in days. Never reads key material."""
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return {}
    when = datetime.fromtimestamp(mtime, timezone.utc).replace(microsecond=0)
    age_days = max(0, int((time.time() - mtime) // 86400))
    return {
        "config_mtime": when.isoformat().replace("+00:00", "Z"),
        "config_age_days": age_days,
    }


def parse_wireguard_conf(text: str) -> dict[str, Any]:
    """Per-peer PresharedKey presence. Key material is never returned (public keys as short hashes)."""
    iface = {"has_private_key": False}
    peers: list[dict[str, Any]] = []
    cur = None
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = {"has_psk": False, "peer_id": "", "allowed_ips": 0, "endpoint": ""} if (
                line[1:-1].strip().lower() == "peer"
            ) else None
            if cur is not None:
                peers.append(cur)
            continue
        if "=" not in line:
            continue
        key, value = (x.strip() for x in line.split("=", 1))
        kl = key.lower()
        if cur is None:
            if kl == "privatekey":
                iface["has_private_key"] = bool(value)
        elif kl == "presharedkey":
            cur["has_psk"] = bool(value)
        elif kl == "publickey":
            cur["peer_id"] = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
        elif kl == "allowedips":
            cur["allowed_ips"] += len([x for x in value.split(",") if x.strip()])
        elif kl == "endpoint":
            cur["endpoint"] = value.rsplit(":", 1)[0].strip("[]") if ":" in value else value
    return {"interface": iface, "peers": peers}


def wireguard_config_fields(path: Path) -> tuple[list[str], dict[str, Any]]:
    """(algorithms, evidence) for one WireGuard config. DPAPI / unreadable configs -> PSK unknown.

    Each peer gets ``config_mtime`` and ``config_age_days`` from the file mtime (rotation
    planning). Private keys and preshared keys are never copied into the result.
    """
    p = Path(path)
    evidence: dict[str, Any] = {"path": str(p), **_wireguard_rotation(p)}
    algorithms = ["WireGuard", "X25519"]
    if p.name.lower().endswith(".dpapi"):
        evidence.update(encrypted="dpapi", psk_status="unknown")
        return algorithms + ["PresharedKey_unknown"], evidence
    try:
        data = p.read_bytes()[:262144]
    except OSError as exc:
        evidence.update(error=type(exc).__name__, psk_status="unknown")
        return algorithms + ["PresharedKey_unknown"], evidence
    text = data.decode("utf-8", errors="replace")
    if b"\x00" in data or "[interface]" not in text.lower():
        evidence.update(encrypted="unreadable", psk_status="unknown")
        return algorithms + ["PresharedKey_unknown"], evidence
    parsed = parse_wireguard_conf(text)
    peers = parsed["peers"]
    without = [pr for pr in peers if not pr["has_psk"]]
    age_days = evidence.get("config_age_days")
    for pr in peers:
        pr["config_mtime"] = evidence.get("config_mtime")
        pr["config_age_days"] = age_days
        pr["psk_rotation_due"] = bool(
            isinstance(age_days, int) and age_days >= WG_PSK_ROTATION_DAYS and pr.get("has_psk")
        )
    evidence.update(
        has_private_key=parsed["interface"]["has_private_key"],
        peer_count=len(peers),
        peers_with_psk=len(peers) - len(without),
        peers_without_psk=len(without),
        peers=peers[:50],
        psk_status="all" if peers and not without else ("none" if peers and len(without) == len(peers) else
                                                         ("partial" if peers else "no_peers")),
    )
    if without:
        algorithms.append("PresharedKey_missing")
    elif peers:
        # Every peer mixes a symmetric PSK into the X25519 handshake: HNDL-resistant interim posture.
        algorithms = ["WireGuard", "PresharedKey_present"]
        evidence["kex"] = "X25519+PSK"
    return algorithms, evidence
