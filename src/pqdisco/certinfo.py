"""X.509 / trust-anchor description helpers shared by probes, host collectors and scoring.

Stdlib-only at import time (shipped in the offline Linux agent bundle). Uses
``cryptography`` when installed, else falls back to ``openssl x509 -text``.
Only public certificate material is parsed — never private keys.
"""

from __future__ import annotations

import base64
import hashlib
import re
import shutil
import struct
import subprocess
from typing import Any, Iterable

# Signature / public-key OIDs that ``cryptography`` may not name (PQ + stateful hash-based).
PQ_OIDS: dict[str, str] = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "1.2.840.113549.1.9.16.3.17": "LMS",  # id-alg-hss-lms-hashsig
    "1.3.6.1.5.5.7.6.34": "XMSS",
    "1.3.6.1.5.5.7.6.35": "XMSS",  # XMSS^MT
}
for _n in range(20, 32):
    PQ_OIDS[f"2.16.840.1.101.3.4.3.{_n}"] = "SLH-DSA"

_CURVE_TOKENS = {
    "secp256r1": "P-256",
    "prime256v1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
}

_PEM_RE = re.compile(
    rb"-----BEGIN (?:TRUSTED )?CERTIFICATE-----(.+?)-----END (?:TRUSTED )?CERTIFICATE-----", re.S
)

EFI_CERT_X509_GUID = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
EFI_CERT_SHA256_GUID = "c1c41626-504c-4092-aca9-41f936934328"


def split_pem_bundle(data: bytes | str) -> list[bytes]:
    """Return DER blobs for every PEM certificate block (bundles may hold hundreds)."""
    raw = data.encode("utf-8", "replace") if isinstance(data, str) else data
    out: list[bytes] = []
    for m in _PEM_RE.finditer(raw):
        try:
            out.append(base64.b64decode(b"".join(m.group(1).split())))
        except Exception:  # noqa: BLE001
            continue
    return out


def load_cert_blobs(data: bytes) -> list[bytes]:
    """PEM bundle → DER list; a lone DER certificate is returned as-is."""
    if b"-----BEGIN" in data:
        return split_pem_bundle(data)
    if data[:1] == b"\x30":
        return [data]
    return []


def _describe_cryptography(der: bytes) -> dict[str, Any] | None:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID
    except Exception:  # noqa: BLE001
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001
        return None
    d: dict[str, Any] = {"parser": "cryptography"}
    d["subject"] = cert.subject.rfc4514_string()
    d["issuer"] = cert.issuer.rfc4514_string()
    d["serial"] = format(cert.serial_number, "x")
    try:
        d["not_before"] = cert.not_valid_before_utc.isoformat()
        d["not_after"] = cert.not_valid_after_utc.isoformat()
    except AttributeError:
        d["not_before"] = cert.not_valid_before.isoformat()
        d["not_after"] = cert.not_valid_after.isoformat()
    sig_oid = cert.signature_algorithm_oid.dotted_string
    d["signature_oid"] = sig_oid
    d["signature_algorithm"] = PQ_OIDS.get(sig_oid) or getattr(cert.signature_algorithm_oid, "_name", sig_oid)

    key_alg, key_size, curve = "unknown", None, None
    try:
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            key_alg, key_size = "RSA", pub.key_size
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            key_alg, key_size, curve = "EC", pub.key_size, pub.curve.name
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            key_alg, key_size = "Ed25519", 256
        elif isinstance(pub, ed448.Ed448PublicKey):
            key_alg, key_size = "Ed448", 456
        elif isinstance(pub, dsa.DSAPublicKey):
            key_alg, key_size = "DSA", pub.key_size
    except Exception:  # noqa: BLE001 — PQ keys may be unsupported by this cryptography build
        oid = getattr(getattr(cert, "public_key_algorithm_oid", None), "dotted_string", "")
        key_alg = PQ_OIDS.get(oid, PQ_OIDS.get(sig_oid, "unknown"))
    d["key_algorithm"], d["key_size"], d["curve"] = key_alg, key_size, curve

    is_ca, path_len = False, None
    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        is_ca, path_len = bool(bc.ca), bc.path_length
    except Exception:  # noqa: BLE001
        pass
    d["is_ca"], d["path_len"] = is_ca, path_len
    ekus: list[str] = []
    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        ekus = [o.dotted_string for o in eku]
    except Exception:  # noqa: BLE001
        pass
    d["eku"] = ekus
    d["code_signing"] = ExtendedKeyUsageOID.CODE_SIGNING.dotted_string in ekus
    d["self_signed"] = cert.subject == cert.issuer
    return d


def _describe_openssl(der: bytes) -> dict[str, Any] | None:
    exe = shutil.which("openssl")
    if not exe:
        return None
    try:
        text = subprocess.run(
            [exe, "x509", "-inform", "DER", "-noout", "-text", "-nameopt", "RFC2253"],
            input=der,
            capture_output=True,
            timeout=15,
            check=False,
        ).stdout.decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return None
    if "Certificate:" not in text:
        return None
    return describe_openssl_text(text)


def describe_openssl_text(text: str) -> dict[str, Any]:
    """Parse ``openssl x509 -noout -text`` output (fallback path; also unit-tested directly)."""

    def grab(pat: str) -> str:
        m = re.search(pat, text, re.M)
        return m.group(1).strip() if m else ""

    d: dict[str, Any] = {"parser": "openssl"}
    d["subject"] = grab(r"^\s*Subject:\s*(.+)$")
    d["issuer"] = grab(r"^\s*Issuer:\s*(.+)$")
    d["not_before"] = grab(r"Not Before\s*:\s*(.+)$")
    d["not_after"] = grab(r"Not After\s*:\s*(.+)$")
    sig = grab(r"Signature Algorithm:\s*(\S+)")
    d["signature_algorithm"] = PQ_OIDS.get(sig, sig)
    pka = grab(r"Public Key Algorithm:\s*(\S+)")
    bits = grab(r"\((\d+)\s*bit\)")
    key_size = int(bits) if bits.isdigit() else None
    curve = grab(r"ASN1 OID:\s*(\S+)") or None
    low = pka.lower()
    if "rsa" in low:
        key_alg = "RSA"
    elif "ecpublickey" in low:
        key_alg = "EC"
    elif "ed25519" in low:
        key_alg, key_size = "Ed25519", 256
    elif "ed448" in low:
        key_alg, key_size = "Ed448", 456
    elif "dsa" in low and not low.startswith(("ml-dsa", "slh-dsa")):
        key_alg = "DSA"
    else:
        key_alg = PQ_OIDS.get(pka) or (pka.upper() if pka.lower().startswith(("ml-dsa", "slh-dsa")) else "unknown")
    d["key_algorithm"], d["key_size"], d["curve"] = key_alg, key_size, curve
    bc = re.search(r"Basic Constraints:.*?\n\s*(.+)", text)
    d["is_ca"] = bool(bc and "CA:TRUE" in bc.group(1))
    d["path_len"] = None
    eku_line = re.search(r"Extended Key Usage:.*?\n\s*(.+)", text)
    ekus = [e.strip() for e in eku_line.group(1).split(",")] if eku_line else []
    d["eku"] = ekus
    d["code_signing"] = any("code signing" in e.lower() or e == "1.3.6.1.5.5.7.3.3" for e in ekus)
    d["self_signed"] = bool(d["subject"]) and d["subject"] == d["issuer"]
    return d


def describe_der(der: bytes) -> dict[str, Any]:
    """Describe one DER certificate. Always returns a dict (``parse_error`` when unparseable)."""
    d = _describe_cryptography(der) or _describe_openssl(der)
    if d is None:
        d = {"parser": "none", "parse_error": "no x509 parser available", "key_algorithm": "unknown"}
    d["sha256"] = hashlib.sha256(der).hexdigest()
    return d


def key_token(desc: dict[str, Any]) -> str:
    """Scoring token for the public key (matches rules/cnsa_algorithms.yaml vocabulary)."""
    alg = str(desc.get("key_algorithm") or "unknown")
    size = desc.get("key_size")
    if alg == "RSA" and size:
        return f"RSA-{size}"
    if alg == "EC":
        curve = str(desc.get("curve") or "")
        return _CURVE_TOKENS.get(curve, curve or (f"EC-{size}" if size else "ECC"))
    if alg == "DSA":
        return "DSA"
    return alg


def cert_tokens(desc: dict[str, Any]) -> list[str]:
    toks = [key_token(desc)]
    sig = str(desc.get("signature_algorithm") or "")
    if sig and sig not in toks:
        toks.append(sig)
    return [t for t in toks if t and t != "unknown"] or ["x509"]


def cert_role(desc: dict[str, Any], *, position: int | None = None) -> str:
    """leaf | self_signed_leaf | intermediate | root.

    A self-signed cert is a root when it is a CA, or when it sits above the leaf in a
    served chain (v1 roots carry no basicConstraints). A self-signed non-CA file on
    disk is a ``self_signed_leaf`` (typical appliance/server cert), not a trust anchor.
    """
    if desc.get("self_signed"):
        if desc.get("is_ca") or (position is not None and position > 0):
            return "root"
        return "self_signed_leaf"
    if desc.get("is_ca") or (position is not None and position > 0):
        return "intermediate"
    return "leaf"


def token_counts(descs: Iterable[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for d in descs:
        t = key_token(d)
        counts[t] = counts.get(t, 0) + 1
    return dict(sorted(counts.items()))


def describe_chain(ders: Iterable[bytes]) -> list[dict[str, Any]]:
    """Describe a served chain in order; each entry gets ``position`` and ``role``."""
    out = []
    for i, der in enumerate(ders):
        d = describe_der(der)
        d["position"] = i
        d["role"] = cert_role(d, position=i)
        out.append(d)
    return out


def compact(desc: dict[str, Any]) -> dict[str, Any]:
    """Evidence-sized subset (no raw DER)."""
    keys = (
        "subject", "issuer", "serial", "not_before", "not_after", "signature_algorithm", "key_algorithm",
        "key_size", "curve", "is_ca", "path_len", "self_signed", "eku", "code_signing", "sha256",
        "position", "role", "parser", "parse_error",
    )
    return {k: desc[k] for k in keys if k in desc and desc[k] not in (None, "", [])}


# ---------------------------------------------------------------------------
# UEFI Secure Boot signature lists (PK / KEK / db / dbx)
# ---------------------------------------------------------------------------


def _guid(b: bytes) -> str:
    d1, d2, d3 = struct.unpack("<IHH", b[:8])
    rest = b[8:16].hex()
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{rest[:4]}-{rest[4:]}"


def parse_efi_signature_lists(data: bytes) -> list[dict[str, Any]]:
    """Parse EFI_SIGNATURE_LIST blobs; returns entries with type and (for X.509) the DER cert.

    Layout: SignatureType GUID(16) | ListSize u32 | HeaderSize u32 | SignatureSize u32 |
    header[HeaderSize] | entries[(ListSize-28-HeaderSize)/SignatureSize] each = Owner GUID(16) + data.
    """
    out: list[dict[str, Any]] = []
    off = 0
    n = len(data)
    while off + 28 <= n:
        sig_type = _guid(data[off : off + 16])
        list_size, header_size, sig_size = struct.unpack("<III", data[off + 16 : off + 28])
        if list_size < 28 or off + list_size > n or sig_size < 16:
            break
        body = off + 28 + header_size
        end = off + list_size
        while body + sig_size <= end:
            owner = _guid(data[body : body + 16])
            payload = data[body + 16 : body + sig_size]
            entry: dict[str, Any] = {"owner": owner}
            if sig_type == EFI_CERT_X509_GUID:
                entry["type"] = "x509"
                entry["der"] = payload
            elif sig_type == EFI_CERT_SHA256_GUID:
                entry["type"] = "sha256"
            else:
                entry["type"] = sig_type
            out.append(entry)
            body += sig_size
        off = end
    return out


MS_2023_CA_MARKERS = ("Windows UEFI CA 2023", "Microsoft UEFI CA 2023", "KEK 2K CA 2023", "Option ROM UEFI CA 2023")
MS_2011_CA_MARKERS = ("Windows Production PCA 2011", "Microsoft Corporation UEFI CA 2011", "KEK CA 2011")


def ms_ca_rotation_status(subjects: Iterable[str]) -> str:
    """'2023_present' | '2011_only' | 'unknown' — Microsoft Secure Boot CA rotation state."""
    subs = list(subjects)
    if any(m.lower() in s.lower() for s in subs for m in MS_2023_CA_MARKERS):
        return "2023_present"
    if any(m.lower() in s.lower() for s in subs for m in MS_2011_CA_MARKERS):
        return "2011_only"
    return "unknown"
