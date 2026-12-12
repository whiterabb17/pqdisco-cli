"""Invoke OS-native collectors and write JSONL under out/raw."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

from pqdisco import proc
from pqdisco.paths import collectors_dir
from pqdisco.schema import dumps_jsonl, make_finding, utc_now


def write_self_test_findings(out_raw: Path, customer_id: str | None = None) -> list[Path]:
    """Write golden-shaped synthetic host JSONL (no OS/network collectors)."""
    out_raw.mkdir(parents=True, exist_ok=True)
    host = platform.node()
    cust = (customer_id or "").strip()
    ts = utc_now()
    base_kw: dict[str, Any] = {
        "host": host,
        "customer_id": cust,
        "run_id": "self-test",
        "collected_at": ts,
    }

    windows_samples = [
        make_finding(
            **base_kw,
            surface="cert",
            algorithms=["RSA-2048", "SHA256withRSA"],
            evidence={
                "thumbprint": "DEADBEEF",
                "not_before": ts,
                "not_after": ts,
                "san": "DNS:test.local",
            },
            collector="windows.Collect-HostCrypto",
            key="self-test-cert",
        ),
        make_finding(
            **base_kw,
            surface="config",
            algorithms=["Schannel-cipher-suite", "AES256-GCM", "enabled"],
            evidence={"registry_path": "HKLM\\...\\Ciphers\\AES256-GCM"},
            collector="windows.Collect-HostCrypto",
            key="self-test-schannel",
            confidence=0.9,
        ),
        make_finding(
            **base_kw,
            surface="tls",
            algorithms=["IIS-HTTPS"],
            evidence={"binding": "*:443:", "thumbprint": "DEADBEEF"},
            collector="windows.Collect-HostCrypto",
            key="self-test-iis",
        ),
        make_finding(
            **base_kw,
            surface="ssh",
            algorithms=["KexAlgorithms", "curve25519-sha256"],
            evidence={"path": "C:\\ProgramData\\ssh\\sshd_config"},
            collector="windows.Collect-EnterpriseSurfaces",
            key="self-test-sshd",
        ),
        make_finding(
            **base_kw,
            surface="config",
            algorithms=["NPS", "RADIUS-EAP", "EAP-TLS"],
            evidence={"note": "synthetic NPS EAP"},
            collector="windows.Collect-EnterpriseSurfaces",
            key="self-test-nps",
        ),
        make_finding(
            **base_kw,
            surface="vendor",
            algorithms=["backup_product", "veeam", "sku_version:12.0"],
            evidence={"sku": "veeam", "version": "12.0"},
            collector="windows.Collect-EnterpriseSurfaces",
            key="self-test-backup",
        ),
        make_finding(
            **base_kw,
            surface="config",
            algorithms=["BitLocker", "FullyEncrypted"],
            evidence={"mount_point": "C:"},
            collector="windows.Collect-EnterpriseSurfaces",
            key="self-test-bitlocker",
        ),
        make_finding(
            **base_kw,
            surface="host",
            algorithms=["windows_self_test"],
            evidence={"mode": "self-test"},
            collector="windows.Collect-EnterpriseSurfaces",
            key="self-test-host",
        ),
    ]

    unix_samples = [
        make_finding(
            **base_kw,
            surface="lib",
            algorithms=["OpenSSL", "OpenSSL 3.0.0"],
            evidence={"openssl_version": "OpenSSL 3.0.0"},
            collector="unix.collect_host_crypto",
            key="self-test-openssl",
        ),
        make_finding(
            **base_kw,
            surface="lib",
            algorithms=["OpenSSL-providers", "default", "legacy"],
            evidence={"provider_names": ["default", "legacy"]},
            collector="unix.collect_host_crypto",
            key="self-test-providers",
        ),
        make_finding(
            **base_kw,
            surface="ssh",
            algorithms=["kex", "curve25519-sha256", "ecdh-sha2-nistp384"],
            evidence={"kex": "curve25519-sha256,ecdh-sha2-nistp384"},
            collector="unix.collect_host_crypto",
            key="self-test-kex",
            confidence=0.9,
        ),
        make_finding(
            **base_kw,
            surface="ssh",
            algorithms=["ciphers", "chacha20-poly1305@openssh.com"],
            evidence={"ciphers": "chacha20-poly1305@openssh.com"},
            collector="unix.collect_host_crypto",
            key="self-test-ciphers",
        ),
        make_finding(
            **base_kw,
            surface="config",
            algorithms=["tls_config", "TLSv1.3", "nginx"],
            evidence={"path": "/etc/nginx/nginx.conf"},
            collector="unix.collect_host_crypto",
            key="self-test-nginx",
        ),
        make_finding(
            **base_kw,
            surface="config",
            algorithms=["WireGuard", "wg0"],
            evidence={"path": "/etc/wireguard/wg0.conf"},
            collector="unix.collect_host_crypto",
            key="self-test-wg",
        ),
        make_finding(
            **base_kw,
            surface="lib",
            algorithms=["openssl_package", "libssl3", "3.0.2"],
            evidence={"package": "libssl3", "version": "3.0.2"},
            collector="unix.collect_host_crypto",
            key="self-test-libssl",
            confidence=0.92,
        ),
        make_finding(
            **base_kw,
            surface="host",
            algorithms=["unix_self_test"],
            evidence={"mode": "self-test"},
            collector="unix.collect_host_crypto",
            key="self-test-unix-host",
        ),
    ]

    written: list[Path] = []
    win_host = out_raw / _scoped_name("windows_host.jsonl", customer_id)
    win_ent = out_raw / _scoped_name("windows_enterprise.jsonl", customer_id)
    unix_host = out_raw / _scoped_name("unix_host.jsonl", customer_id)
    win_host.write_text(dumps_jsonl(windows_samples), encoding="utf-8")
    win_ent.write_text(dumps_jsonl([]), encoding="utf-8")
    unix_host.write_text(dumps_jsonl(unix_samples), encoding="utf-8")
    written.extend([win_host, win_ent, unix_host])

    meta = out_raw / _scoped_name("collection_meta.json", customer_id)
    meta.write_text(
        json.dumps(
            {
                "timestamp": ts,
                "platform": platform.platform(),
                "node": host,
                "mode": "self-test",
                "customer_id": cust,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    written.append(meta)
    return written


def _scoped_name(filename: str, customer_id: str | None) -> str:
    """Prefix collector outputs with customer id when available."""
    from pqdisco.run_manifest import coerce_path_id

    cust = (customer_id or "").strip()
    if not cust:
        return filename
    cust = coerce_path_id(cust, field="customer_id", default="customer")
    if "." not in filename:
        return f"{filename}_{cust}"
    stem, suf = filename.rsplit(".", 1)
    return f"{stem}_{cust}.{suf}"


def load_profile(path: Path) -> dict[str, Any]:
    from pqdisco.fsutil import read_yaml
    from pqdisco.profile import expand_profile

    raw = read_yaml(path)
    if not isinstance(raw, dict):
        raw = {}
    return expand_profile(raw)


def _sanitize_collector_output(text: str, *, limit: int = 2000) -> str:
    """Truncate and redact likely secrets before embedding in findings."""
    import re

    from pqdisco.merge import _redact_secrets

    chunk = (text or "")[-limit:]
    redacted = _redact_secrets({"blob": chunk}).get("blob", chunk)
    if not isinstance(redacted, str):
        redacted = str(redacted)
    return re.sub(
        r"(?i)(password|secret|token|api[_-]?key)\s*[:=]\s*\S+",
        r"\1=[REDACTED]",
        redacted,
    )


def _run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return proc.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _run_ps1(ps1: Path, out_file: Path) -> Path:
    out_file.parent.mkdir(parents=True, exist_ok=True)
    if not ps1.exists():
        out_file.write_text(
            dumps_jsonl(
                [
                    make_finding(
                        host=platform.node(),
                        surface="host",
                        algorithms=["collector_missing"],
                        evidence={"error": f"missing {ps1}"},
                        collector="windows",
                    )
                ]
            ),
            encoding="utf-8",
        )
        return out_file
    cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(ps1),
        "-OutputPath",
        str(out_file),
    ]
    proc = _run(cmd)
    if proc.returncode != 0 and not out_file.exists():
        out_file.write_text(
            dumps_jsonl(
                [
                    make_finding(
                        host=platform.node(),
                        surface="host",
                        algorithms=["collector_error"],
                        evidence={
                            "stderr": _sanitize_collector_output(proc.stderr or "", limit=2000),
                            "stdout": _sanitize_collector_output(proc.stdout or "", limit=1000),
                        },
                        collector=ps1.stem,
                    )
                ]
            ),
            encoding="utf-8",
        )
    return out_file


def run_windows_collectors(out_raw: Path, customer_id: str | None = None) -> list[Path]:
    out_raw.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    host_ps1 = collectors_dir() / "windows" / "Collect-HostCrypto.ps1"
    ent_ps1 = collectors_dir() / "windows" / "Collect-EnterpriseSurfaces.ps1"
    written.append(_run_ps1(host_ps1, out_raw / _scoped_name("windows_host.jsonl", customer_id)))
    written.append(_run_ps1(ent_ps1, out_raw / _scoped_name("windows_enterprise.jsonl", customer_id)))
    return written


def run_unix_collectors(out_raw: Path, customer_id: str | None = None) -> Path:
    script = collectors_dir() / "unix" / "collect_host_crypto.sh"
    out_file = out_raw / _scoped_name("unix_host.jsonl", customer_id)
    out_raw.mkdir(parents=True, exist_ok=True)
    if not script.exists():
        out_file.write_text(
            dumps_jsonl(
                [
                    make_finding(
                        host=platform.node(),
                        surface="host",
                        algorithms=["collector_missing"],
                        evidence={"error": f"missing {script}"},
                        collector="unix",
                    )
                ]
            ),
            encoding="utf-8",
        )
        return out_file
    # Prefer bash
    cmd = ["bash", str(script), str(out_file)]
    proc = _run(cmd)
    if proc.returncode != 0 and not out_file.exists():
        # Fallback: python unix collector
        py = collectors_dir() / "unix" / "collect_host_crypto.py"
        if py.exists():
            proc = _run([sys.executable, str(py), str(out_file)])
        if not out_file.exists():
            out_file.write_text(
                dumps_jsonl(
                    [
                        make_finding(
                            host=platform.node(),
                            surface="host",
                            algorithms=["collector_error"],
                            evidence={
                                "stderr": _sanitize_collector_output(proc.stderr or "", limit=2000),
                            },
                            collector="unix",
                        )
                    ]
                ),
                encoding="utf-8",
            )
    return out_file


def run_acdi(profile: dict[str, Any], out_raw: Path, customer_id: str | None = None) -> Path | None:
    """Run ``acdi scan`` once per ``scan_paths`` entry and convert its CBOMs into findings JSONL.

    Raw CycloneDX output is kept under ``acdi_cbom/`` with a ``.cdx`` suffix so merge ignores it.
    """
    from pqdisco.doctor import resolve_acdi_path

    acdi = resolve_acdi_path(profile)
    paths = [str(p) for p in (profile.get("scan_paths") or []) if str(p).strip()]
    if acdi is None or not paths:
        return None
    cbom_dir = out_raw / "acdi_cbom"
    cbom_dir.mkdir(parents=True, exist_ok=True)
    host = platform.node()
    findings: list[dict[str, Any]] = []
    for i, scan_path in enumerate(paths[:20]):
        cbom = cbom_dir / _scoped_name(f"acdi_{i}.cdx", customer_id)
        cbom.unlink(missing_ok=True)
        try:
            _run([str(acdi), "scan", scan_path, "--format", "cyclonedx-1.7", "--quiet", "-o", str(cbom)])
        except subprocess.TimeoutExpired:
            print(f"WARN: acdi scan of {scan_path} timed out; skipped", file=sys.stderr, flush=True)
            continue
        except OSError as exc:
            print(f"WARN: could not run acdi ({exc}); skipping acdi", file=sys.stderr, flush=True)
            break
        if not cbom.is_file():
            continue
        from pqdisco.storage import promote, read_bytes

        promote(cbom)
        try:
            doc = json.loads(read_bytes(cbom).decode("utf-8-sig"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        findings.extend(acdi_cbom_findings(doc, host=host, scan_path=scan_path))
    from pqdisco.storage import write_text

    out_file = out_raw / _scoped_name("acdi.jsonl", customer_id)
    write_text(out_file, dumps_jsonl(findings))
    return out_file


_ACDI_SURFACES = {
    "certificate": "cert",
    "private-key": "cert",
    "public-key": "cert",
    "protocol": "tls",
    "library": "lib",
}


def acdi_cbom_findings(doc: dict[str, Any], *, host: str, scan_path: str) -> list[dict[str, Any]]:
    """Map acdi CycloneDX 1.7 ``cryptographic-asset`` components to pqdisco findings."""
    out: list[dict[str, Any]] = []
    for comp in doc.get("components") or []:
        if not isinstance(comp, dict) or comp.get("type") != "cryptographic-asset":
            continue
        name = str(comp.get("name") or "").strip()
        if not name:
            continue
        crypto = comp.get("cryptoProperties") or {}
        asset_type = str(crypto.get("assetType") or "algorithm")
        props = {
            str(p.get("name", "")).removeprefix("acdi:"): p.get("value")
            for p in comp.get("properties") or []
            if isinstance(p, dict)
        }
        occurrences = (comp.get("evidence") or {}).get("occurrences") or []
        locations = [str(o.get("location")) for o in occurrences if isinstance(o, dict) and o.get("location")]
        primitive = (crypto.get("algorithmProperties") or {}).get("primitive")
        evidence = {
            "asset_type": asset_type,
            "primitive": primitive,
            "oid": crypto.get("oid"),
            "quantum_safe": props.get("quantum_safe"),
            "hndl_risk": props.get("hndl_risk"),
            "nist_level": props.get("nist_level"),
            "path": locations[0] if locations else scan_path,
            "occurrences": len(locations),
            "sample_locations": locations[:10],
            "scan_path": scan_path,
        }
        out.append(
            make_finding(
                host=host,
                surface=_ACDI_SURFACES.get(asset_type, "config"),
                algorithms=[name],
                evidence={k: v for k, v in evidence.items() if v not in (None, "", [])},
                collector="acdi",
                key=f"acdi:{asset_type}:{name}:{evidence['path']}",
                confidence=0.75,
            )
        )
    return out


def run_artifact_scan(profile: dict[str, Any], out_raw: Path, customer_id: str | None = None) -> Path | None:
    """Native header-only scan of ``scan_paths`` on the collecting host (+ Authenticode on Windows)."""
    paths = [str(p) for p in (profile.get("scan_paths") or []) if str(p).strip()]
    if not paths:
        return None
    from pqdisco.artifacts import scan_paths

    from pqdisco.storage import write_text

    findings = scan_paths(platform.node(), paths[:20], collector="artifact_scan")
    out_file = out_raw / _scoped_name("artifact_scan.jsonl", customer_id)
    write_text(out_file, dumps_jsonl(findings))
    return out_file


def collect_host(profile: dict[str, Any], out_dir: Path) -> list[Path]:
    from pqdisco.storage import promote, write_text

    out_raw = out_dir / "raw"
    out_raw.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    system = platform.system().lower()
    customer_id = (profile.get("customer") or {}).get("id") or profile.get("profile_name")
    meta = out_raw / _scoped_name("collection_meta.json", customer_id)
    write_text(
        meta,
        json.dumps(
            {
                "timestamp": utc_now(),
                "platform": platform.platform(),
                "node": platform.node(),
                "profile": profile.get("profile_name"),
                "customer_id": customer_id,
            },
            indent=2,
        ),
    )
    written.append(meta)
    if system == "windows" or os.name == "nt":
        written.extend(run_windows_collectors(out_raw, customer_id=customer_id))
    else:
        written.append(run_unix_collectors(out_raw, customer_id=customer_id))
    acdi_out = run_acdi(profile, out_raw, customer_id=customer_id)
    if acdi_out:
        written.append(acdi_out)
    scan_out = run_artifact_scan(profile, out_raw, customer_id=customer_id)
    if scan_out:
        written.append(scan_out)
    from pqdisco.remote_collect import collect_remote_devices

    written.extend(collect_remote_devices(profile, out_raw))
    # Seal collector/subprocess plaintext outputs through the active store.
    sealed: list[Path] = []
    for path in written:
        sealed.append(promote(path) if path.is_file() else path)
    return sealed
