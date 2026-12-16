#!/usr/bin/env python3
"""Unix/Linux host crypto inventory."""

from __future__ import annotations

import argparse
import glob
import os
import platform
import re
import socket
import subprocess
from pathlib import Path
from typing import Any

import sys

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "orchestrator"))
from pqdisco import artifacts, certinfo  # noqa: E402
from pqdisco.schema import dumps_jsonl, make_finding  # noqa: E402

HOST_COLLECTOR = "unix.collect_host_crypto"

# OS-vendor managed public CA bundles (summarized, not itemized)
PUBLIC_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
)
PUBLIC_DIR_GLOBS = ("/usr/share/ca-certificates/**/*.crt",)
# Customer-added trust anchors (itemized as trust_anchor)
CUSTOM_ANCHOR_GLOBS = (
    "/etc/pki/ca-trust/source/anchors/*",
    "/usr/local/share/ca-certificates/**/*.crt",
    "/etc/ca-certificates/trust-source/anchors/*",
)
# Other certificate files (server certs, symlinked CA copies — deduped against public set)
OTHER_CERT_GLOBS = (
    "/etc/ssl/certs/*.pem",
    "/etc/ssl/certs/*.crt",
    "/etc/pki/tls/certs/*.crt",
    "/etc/pki/tls/certs/*.pem",
)

EFI_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFI_IMAGE_SECURITY_DB = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
SHIM_LOCK = "605dab50-e046-4300-abb6-3dd810dd8b23"
EFI_VARS = (
    ("PK", EFI_GLOBAL),
    ("KEK", EFI_GLOBAL),
    ("db", EFI_IMAGE_SECURITY_DB),
    ("MokListRT", SHIM_LOCK),
)


def _read_cert_file(path: str) -> list[bytes]:
    try:
        data = Path(path).read_bytes()
    except OSError:
        return []
    if len(data) > 2_000_000:
        return []
    return certinfo.load_cert_blobs(data)


def inventory_cert_files(
    host: str,
    *,
    public_files: list[str],
    custom_anchor_files: list[str],
    other_files: list[str],
) -> list[dict[str, Any]]:
    """Trust-store summary + itemized custom anchors and non-public certificate files."""
    findings: list[dict[str, Any]] = []
    public: dict[str, dict[str, Any]] = {}
    for path in public_files:
        for der in _read_cert_file(path):
            d = certinfo.describe_der(der)
            public.setdefault(d["sha256"], d)

    seen: set[str] = set(public)
    custom_count = 0
    for path, is_anchor in [(p, True) for p in custom_anchor_files] + [(p, False) for p in other_files]:
        for der in _read_cert_file(path):
            d = certinfo.describe_der(der)
            if d["sha256"] in seen:
                continue
            seen.add(d["sha256"])
            role = "trust_anchor" if is_anchor else certinfo.cert_role(d)
            custom_count += int(is_anchor)
            ev = {**certinfo.compact(d), "path": path, "cert_role": role}
            if d.get("key_size"):
                ev["key_size"] = d["key_size"]
            findings.append(
                make_finding(
                    host=host,
                    surface="cert",
                    algorithms=certinfo.cert_tokens(d),
                    evidence=ev,
                    collector=HOST_COLLECTOR,
                    key=f"cert:{d['sha256'][:16]}",
                    confidence=0.9,
                )
            )

    if public or custom_count:
        descs = list(public.values())
        weak = sorted({certinfo.key_token(d) for d in descs} & {"RSA-1024", "RSA-2048", "P-256", "DSA"})
        findings.append(
            make_finding(
                host=host,
                surface="trust_store",
                algorithms=["trust_store_inventory"],
                evidence={
                    "public_anchor_count": len(descs),
                    "custom_anchor_count": custom_count,
                    "public_by_key": certinfo.token_counts(descs),
                    "public_classical_tokens": weak,
                    "bundles": [p for p in public_files if Path(p).exists()][:10],
                    "note": "OS-vendor public roots are managed by distro updates; customer-added anchors are itemized.",
                },
                collector=HOST_COLLECTOR,
                key="trust-store-summary",
                confidence=0.9,
            )
        )
    return findings


def _efivar_payload(path: Path) -> bytes | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return data[4:] if len(data) > 4 else None  # strip 4-byte attributes


def secure_boot_findings(host: str, efivars_dir: str = "/sys/firmware/efi/efivars") -> list[dict[str, Any]]:
    """UEFI Secure Boot state + PK/KEK/db/MOK certificate algorithms (one finding per host)."""
    base = Path(efivars_dir)
    if not base.is_dir():
        return []
    sb = _efivar_payload(base / f"SecureBoot-{EFI_GLOBAL}")
    enabled = None if sb is None else bool(sb[:1] == b"\x01")
    anchors: list[dict[str, Any]] = []
    hash_counts: dict[str, int] = {}
    for name, guid in EFI_VARS:
        payload = _efivar_payload(base / f"{name}-{guid}")
        if not payload:
            continue
        for entry in certinfo.parse_efi_signature_lists(payload):
            if entry.get("type") == "x509":
                d = certinfo.describe_der(entry["der"])
                anchors.append({"var": name, **certinfo.compact(d), "token": certinfo.key_token(d)})
            else:
                hash_counts[name] = hash_counts.get(name, 0) + 1
    mok_state = _run(["mokutil", "--sb-state"]).strip()
    if enabled is None and not anchors and not mok_state:
        return []
    tokens = sorted({a["token"] for a in anchors if a.get("token") and a["token"] != "unknown"})
    rotation = certinfo.ms_ca_rotation_status(a.get("subject", "") for a in anchors)
    return [
        make_finding(
            host=host,
            surface="secure_boot",
            algorithms=tokens or ["secure_boot_state"],
            evidence={
                "cert_role": "secure_boot",
                "secure_boot_enabled": enabled,
                "mokutil_sb_state": mok_state[:200] or None,
                "anchors": anchors[:40],
                "hash_entries": hash_counts,
                "ms_2023_ca_rotation": rotation,
            },
            collector=HOST_COLLECTOR,
            key="secure-boot",
            confidence=0.9 if anchors else 0.6,
        )
    ]


def parse_tpm2_readpublic(text: str) -> dict[str, Any]:
    """Parse ``tpm2_readpublic`` YAML-ish output for the EK key type / size / curve."""
    out: dict[str, Any] = {}
    m = re.search(r"^type:\s*\n?\s*value:\s*(\w+)", text, re.M) or re.search(r"^type:\s*(\w+)", text, re.M)
    if m:
        out["key_type"] = m.group(1).lower()
    m = re.search(r"^(?:rsa)?bits:\s*(\d+)", text, re.M | re.I) or re.search(r"keybits:\s*(\d+)", text, re.I)
    if m:
        out["key_size"] = int(m.group(1))
    m = re.search(r"curve-id:\s*\n?\s*value:\s*(\S+)", text) or re.search(r"curve-id:\s*(\S+)", text)
    if m:
        out["curve"] = m.group(1)
    return out


def tpm_findings(host: str, sys_tpm: str = "/sys/class/tpm/tpm0") -> list[dict[str, Any]]:
    base = Path(sys_tpm)
    major = ""
    try:
        major = (base / "tpm_version_major").read_text(encoding="utf-8").strip()
    except OSError:
        pass
    caps = _run(["tpm2_getcap", "algorithms"])
    if not major and not caps:
        return []
    ek_text = _run(["tpm2_readpublic", "-c", "0x81010001"]) or _run(["tpm2_readpublic", "-c", "0x81010002"])
    ek = parse_tpm2_readpublic(ek_text) if ek_text else {}
    algs: list[str] = []
    if ek.get("key_type") == "rsa" and ek.get("key_size"):
        algs.append(f"RSA-{ek['key_size']}")
    elif ek.get("key_type") == "ecc":
        curve = str(ek.get("curve") or "").upper()
        algs.append({"NIST_P256": "P-256", "NIST_P384": "P-384", "NIST_P521": "P-521"}.get(curve, curve or "ECC"))
    supported = sorted({ln.split(":")[0].strip() for ln in caps.splitlines() if ln and not ln.startswith(" ")})
    ev: dict[str, Any] = {
        "cert_role": "tpm_ek",
        "tpm_version_major": major or None,
        "ek": ek or None,
        "ek_source": "tpm2_readpublic" if ek else "unavailable",
        "tpm_algorithms": supported[:60],
    }
    if ek.get("key_size"):
        ev["key_size"] = ek["key_size"]
    return [
        make_finding(
            host=host,
            surface="tpm",
            algorithms=algs or ["tpm_present"],
            evidence=ev,
            collector=HOST_COLLECTOR,
            key="tpm-ek",
            confidence=0.85 if ek else 0.5,
        )
    ]


def _run(cmd: list[str], *, stderr_merge: bool = False) -> str:
    try:
        return subprocess.check_output(
            cmd,
            stderr=subprocess.STDOUT if stderr_merge else subprocess.DEVNULL,
            text=True,
            timeout=30,
        )
    except Exception:
        return ""


def _parse_sshd_t(host: str, sshd: str, findings: list[dict[str, Any]]) -> None:
    directives = {
        "ciphers": "ciphers",
        "kexalgorithms": "kex",
        "hostkeyalgorithms": "hostkeyalgorithms",
        "macs": "macs",
    }
    combined: list[str] = []
    evidence_all: dict[str, Any] = {}
    for key, label in directives.items():
        m = re.search(rf"^{re.escape(key)}\s+(.+)$", sshd, re.M | re.I)
        if not m:
            continue
        val = m.group(1).strip()
        parts = [p.strip() for p in val.split(",") if p.strip()]
        evidence_all[label] = val
        combined.extend(parts)
        findings.append(
            make_finding(
                host=host,
                surface="ssh",
                algorithms=[label, *parts],
                evidence={"sshd_T": True, label: val},
                collector=HOST_COLLECTOR,
                key=f"sshd-T-{label}",
                confidence=0.9,
            )
        )
    if combined or evidence_all:
        findings.append(
            make_finding(
                host=host,
                surface="ssh",
                algorithms=combined or ["sshd_config"],
                evidence=evidence_all,
                collector=HOST_COLLECTOR,
                key="sshd-T-summary",
                confidence=0.85,
            )
        )


def _openssl_providers(host: str, findings: list[dict[str, Any]]) -> None:
    out = _run(["openssl", "list", "-providers"])
    if not out.strip():
        return
    algs = ["OpenSSL-providers"]
    active: list[str] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.endswith(":"):
            name = line.rstrip(":").strip()
            active.append(name)
            algs.append(name)
        if re.match(r"^\s*name:\s*", line, re.I):
            active.append(line.split(":", 1)[1].strip())
    findings.append(
        make_finding(
            host=host,
            surface="lib",
            algorithms=algs,
            evidence={"providers_output": out.strip()[:4000], "provider_names": active},
            collector=HOST_COLLECTOR,
            key="openssl-providers",
            confidence=0.9,
        )
    )


def _openssl_pq_capability(host: str, findings: list[dict[str, Any]], runner=None) -> None:
    """ML-DSA / SLH-DSA / LMS / XMSS signatures and ML-KEM KEMs offered by local OpenSSL providers."""
    run = runner or _run
    sigs = run(["openssl", "list", "-signature-algorithms"]) or ""
    kems = run(["openssl", "list", "-kem-algorithms"]) or ""
    if not sigs.strip() and not kems.strip():
        return
    sig_toks = artifacts.parse_openssl_alg_list(sigs)
    kem_toks = artifacts.parse_openssl_alg_list(kems)
    providers = sorted(set(re.findall(r"@\s*([\w.-]+)", sigs + "\n" + kems)))
    algs = ["openssl_pq_capability"] + sig_toks + [t for t in kem_toks if t not in sig_toks]
    if not sig_toks and not kem_toks:
        algs.append("openssl_no_pq_algorithms")
    findings.append(
        make_finding(
            host=host,
            surface="lib",
            algorithms=algs,
            evidence={
                "pq_signature_algorithms": sig_toks,
                "pq_kem_algorithms": kem_toks,
                "providers": providers,
                "oqsprovider": "oqsprovider" in providers or "oqs" in (sigs + kems).lower(),
            },
            collector=HOST_COLLECTOR,
            key="openssl-pq-capability",
            confidence=0.85,
        )
    )


def _ssh_pub_paths() -> list[str]:
    out: list[str] = []
    for pat in (
        "/etc/ssh/ssh_host_*_key.pub",
        "/etc/ssh/*.pub",
        str(Path.home() / ".ssh" / "*.pub"),
        str(Path.home() / ".ssh" / "authorized_keys"),
        "/root/.ssh/authorized_keys",
        "/home/*/.ssh/authorized_keys",
    ):
        for p in glob.glob(pat)[:200]:
            if p not in out:
                out.append(p)
    return out


def ssh_pubkey_findings(host: str, paths: list[str]) -> list[dict[str, Any]]:
    """Public SSH keys with decoded algorithm and size (no ssh-keygen dependency)."""
    findings: list[dict[str, Any]] = []
    for path in paths:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")[:262144]
        except OSError:
            continue
        keys = artifacts.parse_ssh_pubkeys(text, limit=200)
        for i, k in enumerate(keys):
            ev = {"path": path, **{x: k[x] for x in ("key_size", "curve", "sha256", "cert") if k.get(x) not in (None, "")}}
            if path.endswith("authorized_keys"):
                ev["authorized_key"] = True
            findings.append(
                make_finding(
                    host=host,
                    surface="ssh",
                    algorithms=artifacts.ssh_key_tokens(k),
                    evidence=ev,
                    collector=HOST_COLLECTOR,
                    key=path if len(keys) == 1 else f"{path}:{i}",
                )
            )
    return findings


APT_KEYRING_GLOBS = (
    "/etc/apt/trusted.gpg",
    "/etc/apt/trusted.gpg.d/*",
    "/usr/share/keyrings/*.gpg",
    "/usr/share/keyrings/*.asc",
    "/etc/apt/keyrings/*",
)


def package_signing_findings(host: str, runner=None, keyring_globs: tuple[str, ...] = APT_KEYRING_GLOBS) -> list[dict[str, Any]]:
    """Package-repository signing keys: rpm ``gpg-pubkey`` entries and apt keyrings (public keys only)."""
    run = runner or _run
    findings: list[dict[str, Any]] = []
    names = (run(["rpm", "-q", "gpg-pubkey"]) or "").split()
    for name in [n for n in names if n.startswith("gpg-pubkey-")][:100]:
        info = run(["rpm", "-qi", name]) or ""
        keys = artifacts.pgp_key_info(info.encode("utf-8", "replace"))
        findings.extend(
            artifacts.pgp_findings(host, keys, path=f"rpm:{name}", collector=HOST_COLLECTOR,
                                   signing_kind="package_signing")
        )
    seen: set[str] = set()
    for pat in keyring_globs:
        for path in sorted(glob.glob(pat))[:200]:
            p = Path(path)
            if not p.is_file() or path in seen:
                continue
            seen.add(path)
            try:
                data = p.read_bytes()[:1_000_000]
            except OSError:
                continue
            keys = artifacts.pgp_key_info(data)
            findings.extend(
                artifacts.pgp_findings(host, keys, path=path, collector=HOST_COLLECTOR, signing_kind="package_signing")
            )
    uniq: dict[str, dict[str, Any]] = {}
    for f in findings:
        uniq.setdefault(f["asset_id"], f)
    return list(uniq.values())


def _package_ssl_versions(host: str, findings: list[dict[str, Any]]) -> None:
    """Explicit openssl/libssl package version lines from dpkg/rpm."""
    pkg_out = _run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"]) or _run(
        ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\n"]
    )
    if not pkg_out:
        return
    ssl_re = re.compile(r"^(libssl|openssl|libcrypto)", re.I)
    for line in pkg_out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name, ver = parts[0], parts[1]
        if not ssl_re.search(name):
            continue
        algs = ["openssl_package", name, ver]
        low = f"{name} {ver}".lower()
        if "1.0" in low:
            algs.extend(["OpenSSL 1.0", "openssl/1.0"])
        if "1.1" in low:
            algs.extend(["OpenSSL 1.1", "openssl/1.1"])
        findings.append(
            make_finding(
                host=host,
                surface="lib",
                algorithms=algs,
                evidence={"package": name, "version": ver},
                collector=HOST_COLLECTOR,
                key=f"pkg-ssl-{name}",
                confidence=0.92,
            )
        )


IKE_CONFIG_GLOBS = (
    "/etc/swanctl/swanctl.conf",
    "/etc/swanctl/conf.d/*.conf",
    "/etc/strongswan/swanctl/swanctl.conf",
    "/etc/strongswan/swanctl/conf.d/*.conf",
    "/etc/ipsec.conf",
    "/etc/strongswan/ipsec.conf",
    "/etc/ipsec.d/*.conf",
)


def ike_config_findings(host: str, globs: tuple[str, ...] = IKE_CONFIG_GLOBS, runner=None) -> list[dict[str, Any]]:
    """strongSwan / Libreswan IKE + ESP proposals per config file (secrets files are never read)."""
    runner = runner or _run
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for g in globs:
        for path in sorted(glob.glob(g))[:50]:
            if path in seen or "secret" in Path(path).name.lower():
                continue
            seen.add(path)
            try:
                text = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            parsed = artifacts.parse_ike_config(text)
            if not parsed["proposals"] and not parsed["conns"]:
                continue
            stack = "Libreswan" if "/ipsec.d/" in path or re.search(r"(?m)^\s*config\s+setup", text) and \
                re.search(r"(?m)^\s*(ikev2|phase2alg)\s*=", text) else "strongSwan"
            algs = ["IKE", stack, *parsed["tokens"]]
            if parsed["ppk"]:
                algs.append("RFC8784_PPK")
            if not parsed["proposals"]:
                algs.append("ike_default_proposals")
            out.append(
                make_finding(
                    host=host,
                    surface="ike",
                    algorithms=algs,
                    evidence={"path": path, "stack": stack, "conns": parsed["conns"],
                              "proposals": parsed["proposals"], "ppk": parsed["ppk"]},
                    collector=HOST_COLLECTOR,
                    key=path,
                    confidence=0.88,
                )
            )
    sas = runner(["swanctl", "--list-sas"])
    tokens = artifacts.parse_swanctl_sas(sas) if sas else []
    if tokens:
        out.append(
            make_finding(
                host=host,
                surface="ike",
                algorithms=["IKE", "strongSwan", "negotiated_sa", *tokens],
                evidence={"source": "swanctl --list-sas", "negotiated": tokens},
                collector=HOST_COLLECTOR,
                key="swanctl-list-sas",
                confidence=0.95,
            )
        )
    return out


def _vpn_stacks(host: str, findings: list[dict[str, Any]], *, wireguard_dir: Path | None = None) -> None:
    findings.extend(ike_config_findings(host))
    # Per-peer rotation fields (config_mtime, config_age_days) come from wireguard_config_fields.
    # Key material is never included.
    wg = Path(wireguard_dir) if wireguard_dir is not None else Path("/etc/wireguard")
    if wg.is_dir():
        for conf in sorted(wg.glob("*.conf"))[:20]:
            algs, evidence = artifacts.wireguard_config_fields(conf)
            findings.append(
                make_finding(
                    host=host,
                    surface="config",
                    algorithms=algs + [conf.stem],
                    evidence=evidence,
                    collector=HOST_COLLECTOR,
                    key=str(conf),
                    confidence=0.88,
                )
            )
    if _run(["which", "wg"]):
        findings.append(
            make_finding(
                host=host,
                surface="config",
                algorithms=["WireGuard", "wg-binary"],
                evidence={"binary": "wg"},
                collector=HOST_COLLECTOR,
                key="wireguard-binary",
            )
        )


def _web_tls_scrape(host: str, findings: list[dict[str, Any]]) -> None:
    config_globs = [
        "/etc/nginx/**/*.conf",
        "/etc/apache2/**/*.conf",
        "/etc/httpd/**/*.conf",
        "/etc/haproxy/*.cfg",
    ]
    for g in config_globs:
        for path in glob.glob(g, recursive=True)[:100]:
            try:
                text = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if not re.search(
                r"ssl_certificate|SSLCertificate|ssl-default-bind|ssl_protocols|SSLProtocol|ssl_ciphers|SSLCipherSuite",
                text,
                re.I,
            ):
                continue
            algs = ["tls_config"]
            if re.search(r"TLSv1\.3", text):
                algs.append("TLSv1.3")
            if re.search(r"TLSv1\.2", text):
                algs.append("TLSv1.2")
            if re.search(r"TLSv1\.0|TLSv1\.1|SSLProtocol.*TLSv1[^\.]", text):
                algs.append("TLSv1.0")
            curves = re.findall(r"(secp\w+|P-\d+|X25519|prime256v1)", text)
            algs.extend(curves)
            cipher_lines = re.findall(
                r"(?im)^\s*(?:ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers)\s+(.+)$",
                text,
            )
            for cl in cipher_lines[:3]:
                algs.extend(x.strip() for x in cl.split(":") if x.strip())
            findings.append(
                make_finding(
                    host=host,
                    surface="config",
                    algorithms=algs,
                    evidence={"path": path, "cipher_directives": cipher_lines[:5]},
                    collector=HOST_COLLECTOR,
                    key=path,
                    confidence=0.82,
                )
            )


def collect() -> list[dict[str, Any]]:
    host = socket.gethostname()
    findings: list[dict[str, Any]] = []

    ov = _run(["openssl", "version"])
    if ov:
        findings.append(
            make_finding(
                host=host,
                surface="lib",
                algorithms=["OpenSSL", ov.strip()],
                evidence={"openssl_version": ov.strip()},
                collector=HOST_COLLECTOR,
                key="openssl-version",
            )
        )

    _openssl_providers(host, findings)
    _package_ssl_versions(host, findings)

    _openssl_pq_capability(host, findings)
    for step in (lambda: ssh_pubkey_findings(host, _ssh_pub_paths()), lambda: package_signing_findings(host)):
        try:
            findings.extend(step())
        except Exception as exc:  # noqa: BLE001 — never lose the whole host inventory to one parser
            findings.append(
                make_finding(host=host, surface="host", algorithms=["collector_error"],
                             evidence={"error": str(exc)[:200]}, collector=HOST_COLLECTOR,
                             key=f"err-{type(exc).__name__}-{str(exc)[:60]}")
            )

    def _expand(globs: tuple[str, ...], limit: int = 500) -> list[str]:
        out: list[str] = []
        for g in globs:
            out.extend(sorted(glob.glob(g, recursive=True))[:limit])
        return out

    findings.extend(
        inventory_cert_files(
            host,
            public_files=[p for p in PUBLIC_BUNDLES if Path(p).exists()] + _expand(PUBLIC_DIR_GLOBS),
            custom_anchor_files=_expand(CUSTOM_ANCHOR_GLOBS, 200),
            other_files=_expand(OTHER_CERT_GLOBS, 300),
        )
    )
    findings.extend(secure_boot_findings(host))
    findings.extend(tpm_findings(host))

    sshd = _run(["sshd", "-T"])
    if sshd:
        _parse_sshd_t(host, sshd, findings)

    _web_tls_scrape(host, findings)
    _vpn_stacks(host, findings)

    pkg_out = _run(["dpkg-query", "-W", "-f=${Package} ${Version}\n"]) or _run(
        ["rpm", "-qa", "--qf", "%{NAME} %{VERSION}\n"]
    )
    interest = (
        "openssh",
        "openssl",
        "strongswan",
        "wireguard",
        "openvpn",
        "sophos",
        "acronis",
        "cisco",
        "anyconnect",
        "fortinet",
        "nginx",
        "haproxy",
        "apache2",
        "httpd",
        "freeipa",
        "certmonger",
        "wpa_supplicant",
        "hostapd",
        "freeradius",
        "veeam",
    )
    if pkg_out:
        for line in pkg_out.splitlines():
            low = line.lower()
            if not any(x in low for x in interest):
                continue
            if re.match(r"^(libssl|openssl|libcrypto)", line.split()[0], re.I):
                continue
            algs = ["installed_package"] + line.split()[:2]
            if "openssl 1.0" in low or "openssl1.0" in low or "libssl1.0" in low:
                algs.append("OpenSSL 1.0")
                algs.append("openssl/1.0")
            if (
                "openssl 1.1" in low
                or "openssl1.1" in low
                or "libssl1.1" in low
                or "libssl 1.1" in low
            ):
                algs.append("OpenSSL 1.1")
                algs.append("openssl/1.1")
            findings.append(
                make_finding(
                    host=host,
                    surface="vendor",
                    algorithms=algs,
                    evidence={"package_line": line.strip()},
                    collector=HOST_COLLECTOR,
                    key=f"pkg-{line.strip()[:80]}",
                )
            )

    for cfg in ("/etc/wpa_supplicant/wpa_supplicant.conf", "/etc/hostapd/hostapd.conf"):
        p = Path(cfg)
        if not p.exists():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        algs = ["WiFi", Path(cfg).stem]
        key_mgmt_lines = re.findall(r"(?im)^\s*(?:wpa_)?key_mgmt\s*=\s*(.+)$", text)
        is_wpa3 = any(re.search(r"(?i)\b(sae|wpa3)\b", km) for km in key_mgmt_lines)
        is_wpa2 = bool(
            re.search(
                r"(?i)^\s*wpa\s*=\s*[23]\b|^\s*rsn_[a-z0-9_]*\s*=|\bproto\s*=\s*[^\n]*\bRSN\b",
                text,
                re.M,
            )
        )
        proto_lines = re.findall(r"(?im)^\s*proto\s*=\s*(.+)$", text)
        proto_has_wpa = any(re.search(r"(?i)\bWPA\b", p) for p in proto_lines)
        proto_has_rsn = any(re.search(r"(?i)\bRSN\b", p) for p in proto_lines)
        is_wpa1 = bool(re.search(r"(?i)^\s*wpa\s*=\s*[13]\b", text, re.M)) or proto_has_wpa or (
            bool(re.search(r"(?i)(?:wpa_)?key_mgmt\s*=\s*[^\n]*\bWPA-PSK\b", text))
            and not is_wpa2
            and not is_wpa3
        )
        if proto_has_wpa and proto_has_rsn:
            is_wpa1 = True
        if is_wpa3:
            algs.append("WPA3")
        if is_wpa2:
            algs.append("WPA2")
        if re.search(r"(?i)\bwep\b", text):
            algs.append("WEP")
        if re.search(r"(?i)\btkip\b", text):
            algs.append("TKIP")
        if re.search(r"(?i)eap-md5", text):
            algs.append("EAP-MD5")
        elif re.search(r"(?i)eap-leap|\bleap\b", text):
            algs.append("EAP-LEAP")
        if re.search(r"(?i)ieee8021x|eap=", text):
            algs.append("ieee8021x")
        if is_wpa1:
            algs.append("wpa1")
            algs.append("wpa-")

        findings.append(
            make_finding(
                host=host,
                surface="config",
                algorithms=algs,
                evidence={"path": cfg},
                collector=HOST_COLLECTOR,
                key=cfg,
            )
        )

    findings.append(
        make_finding(
            host=host,
            surface="host",
            algorithms=["unix_inventory_complete", platform.platform()],
            evidence={"platform": platform.platform()},
            collector=HOST_COLLECTOR,
            key="complete",
        )
    )
    return findings


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("output")
    ap.add_argument("--scan-path", action="append", default=[], help="Header-only artifact scan root (repeatable)")
    args = ap.parse_args()
    findings = collect()
    if args.scan_path:
        findings.extend(artifacts.scan_paths(socket.gethostname(), args.scan_path, collector=HOST_COLLECTOR))
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(dumps_jsonl(findings), encoding="utf-8")
    print(f"Wrote {len(findings)} findings to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())