"""Offline host agent bundles and signed evidence pack ingest (Phase 7)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pqdisco.paths import agents_dir, collectors_dir, resources_root
from pqdisco.run_manifest import (
    host_scoped_raw_name,
    run_dir,
    sanitize_path_id,
    sha256_bytes,
    sha256_file,
)
from pqdisco.schema import utc_now


class AgentIngestError(Exception):
    """Evidence pack failed validation or ingest."""


_SHA256SUMS_LINE = re.compile(r"^([a-fA-F0-9]{64})\s{2}(.+)$")

# Offline unix collectors import these via ``orchestrator/`` on PYTHONPATH (see agents/linux/collect_agent.sh).
_BUNDLED_MODULES = ("schema.py", "certinfo.py", "artifacts.py")


def parse_sha256sums(text: str) -> dict[str, str]:
    """Map archive-relative path → expected sha256 hex."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _SHA256SUMS_LINE.match(line)
        if not m:
            raise AgentIngestError(f"invalid SHA256SUMS line: {line!r}")
        digest, rel = m.group(1).lower(), m.group(2).strip().replace("\\", "/")
        out[rel] = digest
    return out


def format_sha256sums(entries: dict[str, str]) -> str:
    """entries: rel_path → sha256 hex."""
    lines = [f"{digest}  {rel}" for rel, digest in sorted(entries.items())]
    return "\n".join(lines) + ("\n" if lines else "")


def hmac_sha256sums(sha256sums_bytes: bytes, key: bytes) -> str:
    return hmac.new(key, sha256sums_bytes, hashlib.sha256).hexdigest()


def verify_hmac_signature(sha256sums_path: Path, sig_path: Path, *, key: bytes) -> None:
    body = sha256sums_path.read_bytes()
    expected = hmac_sha256sums(body, key)
    got = sig_path.read_text(encoding="utf-8").strip().lower()
    if got != expected:
        raise AgentIngestError("SHA256SUMS HMAC signature mismatch (pack may be tampered)")


def verify_pack_agent_hmac(
    zf: zipfile.ZipFile,
    names: set[str],
    *,
    require_hmac: bool,
    allow_unsigned_agents: bool,
) -> None:
    """Enforce or optionally verify SHA256SUMS HMAC signature."""
    if not require_hmac or allow_unsigned_agents:
        sig_name = "SHA256SUMS.sig"
        key_raw = os.environ.get("AGENT_HMAC_KEY", "")
        if sig_name in names and key_raw:
            import tempfile

            with tempfile.TemporaryDirectory() as td:
                sums_path = Path(td) / "SHA256SUMS"
                sig_path = Path(td) / "SHA256SUMS.sig"
                sums_path.write_bytes(zf.read("SHA256SUMS"))
                sig_path.write_bytes(zf.read(sig_name))
                verify_hmac_signature(sums_path, sig_path, key=key_raw.encode("utf-8"))
        elif sig_name in names and not key_raw:
            import warnings

            warnings.warn(
                "SHA256SUMS.sig present but AGENT_HMAC_KEY unset — "
                "signature NOT verified (checksum-only).",
                UserWarning,
                stacklevel=3,
            )
            print(
                "WARN: agent pack has SHA256SUMS.sig but AGENT_HMAC_KEY is unset; "
                "HMAC not verified.",
                flush=True,
            )
        return

    key_raw = os.environ.get("AGENT_HMAC_KEY", "").strip()
    if not key_raw:
        raise AgentIngestError(
            "Agent pack HMAC required but AGENT_HMAC_KEY is unset on the assessor"
        )
    sig_name = "SHA256SUMS.sig"
    if sig_name not in names:
        raise AgentIngestError("Agent pack HMAC required but SHA256SUMS.sig is missing")
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        sums_path = Path(td) / "SHA256SUMS"
        sig_path = Path(td) / "SHA256SUMS.sig"
        sums_path.write_bytes(zf.read("SHA256SUMS"))
        sig_path.write_bytes(zf.read(sig_name))
        verify_hmac_signature(sums_path, sig_path, key=key_raw.encode("utf-8"))


def verify_zip_checksums(zf: zipfile.ZipFile, sums: dict[str, str]) -> None:
    names = {n.replace("\\", "/") for n in zf.namelist()}
    for rel, expected in sums.items():
        if rel not in names:
            raise AgentIngestError(f"SHA256SUMS lists missing member: {rel}")
        data = zf.read(rel)
        actual = sha256_bytes(data)
        if actual != expected:
            raise AgentIngestError(
                f"checksum mismatch for {rel}: expected {expected}, got {actual}"
            )


def agent_ingests_path(out_base: Path, run_id: str) -> Path:
    return run_dir(out_base, run_id) / "agent_ingests.json"


def load_ingested_agent_hosts(out_base: Path, run_id: str, customer_id: str) -> set[str]:
    path = agent_ingests_path(out_base, run_id)
    if not path.is_file():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return set()
    hosts: set[str] = set()
    for row in data.get("hosts") or []:
        if not isinstance(row, dict):
            continue
        if str(row.get("customer_id") or "") != str(customer_id):
            continue
        hid = str(row.get("host_id") or "").strip()
        if hid:
            hosts.add(hid)
    return hosts


def record_agent_ingest(
    out_base: Path,
    run_id: str,
    *,
    customer_id: str,
    host_id: str,
    raw_files: list[str],
    zip_path: Path | None = None,
) -> Path:
    dest = agent_ingests_path(out_base, run_id)
    payload: dict[str, Any]
    if dest.is_file():
        try:
            payload = json.loads(dest.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            payload = {"run_id": run_id, "hosts": []}
    else:
        payload = {"run_id": run_id, "hosts": []}
    payload.setdefault("hosts", [])
    payload["hosts"] = [h for h in payload["hosts"] if h.get("host_id") != host_id]
    payload["hosts"].append(
        {
            "customer_id": customer_id,
            "host_id": host_id,
            "ingested_at": utc_now(),
            "raw_files": raw_files,
            "source_zip": str(zip_path) if zip_path else None,
        }
    )
    dest.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return dest


def _agent_host_id_from_row(row: dict[str, Any]) -> str:
    for key in ("host_id", "name", "hostname"):
        val = str(row.get(key) or "").strip()
        if val:
            if key == "hostname" and "." in val:
                return val.split(".")[0]
            return val
    return ""


def _device_as_agent_host(device: dict[str, Any]) -> dict[str, Any] | None:
    mode = str(device.get("collection") or "local").strip().lower()
    if mode != "agent":
        return None
    host_id = _agent_host_id_from_row(device)
    if not host_id:
        host_id = str(device.get("ip") or "").strip()
    if not host_id:
        return None
    row = dict(device)
    row.setdefault("host_id", host_id)
    role = str(device.get("role") or "").lower()
    platform = str(device.get("platform") or device.get("os") or "").strip().lower()
    if not platform:
        if role == "windows_server":
            platform = "windows"
        elif role == "linux_server":
            platform = "linux"
    if platform:
        row.setdefault("platform", platform)
    return row


def _agent_settings_block(source: dict[str, Any] | None) -> dict[str, Any]:
    if not source:
        return {}
    block = source.get("agent")
    return block if isinstance(block, dict) else {}


def profile_agent_require_hmac(profile: dict[str, Any] | None) -> bool:
    """Whether agent ingest must verify HMAC (default true when profile lists agent collection)."""
    block = _agent_settings_block(profile)
    if "require_hmac" in block and block["require_hmac"] is not None:
        return bool(block["require_hmac"])
    if profile and profile_agent_hosts(profile):
        return True
    return False


def resolve_agent_require_hmac(
    profile: dict[str, Any] | None = None,
    *,
    settings: dict[str, Any] | None = None,
    explicit: bool | None = None,
) -> bool:
    """Merge explicit flag, profile agent.require_hmac, UI settings, and agent-host default."""
    if explicit is not None:
        return bool(explicit)
    block = _agent_settings_block(settings)
    if "require_hmac" in block and block["require_hmac"] is not None:
        return bool(block["require_hmac"])
    return profile_agent_require_hmac(profile)


def legacy_hosts_warning(profile: dict[str, Any]) -> str | None:
    """Warn when hosts[] is used but devices[] omit collection entirely."""
    legacy = profile.get("hosts") or []
    if not legacy:
        return None
    devices = profile.get("devices") or profile.get("_devices") or []
    if not devices:
        return None
    if any(isinstance(d, dict) and str(d.get("collection") or "").strip() for d in devices):
        return None
    return (
        "WARN: profile uses legacy hosts[] for deep inventory collection; "
        "set collection on each devices[] row (local|agent|remote_winrm|remote_ssh|skip) "
        "and retire hosts[]."
    )


def profile_agent_hosts(profile: dict[str, Any]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []

    for device in profile.get("devices") or profile.get("_devices") or []:
        if not isinstance(device, dict):
            continue
        row = _device_as_agent_host(device)
        if not row:
            continue
        hid = _agent_host_id_from_row(row)
        if not hid or hid in seen:
            continue
        seen.add(hid)
        out.append(row)

    for row in profile.get("hosts") or []:
        if not isinstance(row, dict):
            continue
        mode = str(row.get("collection") or "local").strip().lower()
        if mode != "agent":
            continue
        hid = _agent_host_id_from_row(row)
        if not hid or hid in seen:
            continue
        seen.add(hid)
        out.append(row)
    return out


def missing_agent_hosts(
    profile: dict[str, Any],
    out_base: Path,
    run_id: str,
) -> list[str]:
    customer_id = (profile.get("customer") or {}).get("id") or profile.get("profile_name") or ""
    required = profile_agent_hosts(profile)
    if not required:
        return []
    ingested = load_ingested_agent_hosts(out_base, run_id, str(customer_id))
    missing: list[str] = []
    for h in required:
        hid = str(h.get("host_id") or h.get("hostname") or h.get("name") or "").strip()
        if not hid:
            missing.append("<unset-host_id>")
        elif hid not in ingested:
            missing.append(hid)
    return missing


def format_missing_agent_hosts_message(
    profile: dict[str, Any],
    out_base: Path,
    run_id: str,
) -> str | None:
    parts: list[str] = []
    legacy = legacy_hosts_warning(profile)
    if legacy:
        parts.append(legacy)
    missing = missing_agent_hosts(profile, out_base, run_id)
    if missing:
        customer_id = (profile.get("customer") or {}).get("id") or "customer"
        parts.append(
            "FAIL: customer profile lists hosts with collection: agent but no ingested "
            f"evidence pack for this run.\n"
            f"  customer_id={customer_id}\n"
            f"  run_id={run_id}\n"
            f"  missing host_id(s): {', '.join(missing)}\n"
            "  Run the offline agent on each host, then: pqdisco agent ingest <pack.zip>\n"
            "  Or pass --allow-missing-agents to continue without deep host inventory."
        )
    if not parts:
        return None
    return "\n".join(parts)


def _windows_bundle_members(root: Path) -> list[tuple[Path, str]]:
    pairs: list[tuple[Path, str]] = []
    agent_ps1 = agents_dir(root) / "windows" / "Collect-Agent.ps1"
    if agent_ps1.is_file():
        pairs.append((agent_ps1, "agent/windows/Collect-Agent.ps1"))
    readme = agents_dir(root) / "README.md"
    if readme.is_file():
        pairs.append((readme, "agent/README.md"))
    for rel in (
        "windows/Collect-HostCrypto.ps1",
        "windows/Collect-EnterpriseSurfaces.ps1",
    ):
        src = collectors_dir(root) / rel.replace("/", os.sep)
        if src.is_file():
            pairs.append((src, f"collectors/{rel}"))
    sig_readme = agents_dir(root) / "SIGNING.md"
    if sig_readme.is_file():
        pairs.append((sig_readme, "agent/SIGNING.md"))
    return pairs


def _linux_bundle_members(root: Path) -> list[tuple[Path, str]]:
    pairs: list[tuple[Path, str]] = []
    for name in ("collect_agent.sh", "pack_evidence.py"):
        src = agents_dir(root) / "linux" / name
        if src.is_file():
            pairs.append((src, f"agent/linux/{name}"))
    readme = agents_dir(root) / "README.md"
    if readme.is_file():
        pairs.append((readme, "agent/README.md"))
    for rel in ("unix/collect_host_crypto.py", "unix/collect_host_crypto.sh"):
        src = collectors_dir(root) / rel.replace("/", os.sep)
        if src.is_file():
            pairs.append((src, f"collectors/{rel}"))
    pkg_dir = Path(__file__).resolve().parent
    for name in _BUNDLED_MODULES:
        src = pkg_dir / name
        if src.is_file():
            pairs.append((src, f"orchestrator/pqdisco/{name}"))
    sig_readme = agents_dir(root) / "SIGNING.md"
    if sig_readme.is_file():
        pairs.append((sig_readme, "agent/SIGNING.md"))
    return pairs


def bundle_agent(out_path: Path, platform: str, *, root: Path | None = None) -> Path:
    """Zip offline agent scripts and bundled collectors for customer execution."""
    root = root or resources_root()
    plat = platform.strip().lower()
    if plat not in {"windows", "linux"}:
        raise ValueError(f"unsupported platform: {platform!r}")

    members = _windows_bundle_members(root) if plat == "windows" else _linux_bundle_members(root)
    if not members:
        raise FileNotFoundError(f"no agent files found under {agents_dir(root)}")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "bundle_type": "pqdisco_agent",
        "platform": plat,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": [arc for _, arc in members],
    }
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for src, arc in members:
            zf.write(src, arcname=arc)
        zf.writestr(
            "BUNDLE.json",
            json.dumps(manifest, indent=2, sort_keys=True),
        )
    return out_path


def bundle_agent_all(out_stem: Path, *, root: Path | None = None) -> list[Path]:
    """Write <stem>_windows.zip and <stem>_linux.zip."""
    root = root or resources_root()
    if out_stem.suffix.lower() == ".zip":
        stem = out_stem.with_suffix("")
    else:
        stem = out_stem
    paths = [
        bundle_agent(Path(f"{stem}_windows.zip"), "windows", root=root),
        bundle_agent(Path(f"{stem}_linux.zip"), "linux", root=root),
    ]
    return paths


@dataclass
class IngestResult:
    run_id: str
    customer_id: str
    host_id: str
    manifest_path: Path
    raw_paths: list[Path]
    agent_ingests_path: Path


def build_agent_evidence_zip(
    dest: Path,
    *,
    customer_id: str,
    run_id: str,
    host_id: str,
    raw_files: list[Path],
    profile_path: Path | None = None,
    collectors: list[str] | None = None,
) -> Path:
    """Build evidence.zip matching the Phase 1 / Phase 7 ingest contract (tests + agents)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    files_meta: list[dict[str, Any]] = []
    sums: dict[str, str] = {}
    for path in raw_files:
        if not path.is_file():
            continue
        rel = f"raw/{path.name}"
        sums[rel] = sha256_file(path)
        files_meta.append(
            {
                "path": rel,
                "name": path.name,
                "sha256": sums[rel],
                "size": path.stat().st_size,
            }
        )
    manifest: dict[str, Any] = {
        "run_id": run_id,
        "customer_id": customer_id,
        "host_id": host_id,
        "created_at": utc_now(),
        "agent": True,
        "collectors": collectors or [],
        "files": files_meta,
        "file_count": len(files_meta),
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    sums["manifest.json"] = sha256_bytes(manifest_bytes)

    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", manifest_bytes)
        if profile_path and profile_path.is_file():
            prof_arc = f"profile/{profile_path.name}"
            zf.write(profile_path, arcname=prof_arc)
        for path in raw_files:
            if path.is_file():
                zf.write(path, arcname=f"raw/{path.name}")
        sums_text = format_sha256sums(sums)
        zf.writestr("SHA256SUMS", sums_text)
        key = os.environ.get("AGENT_HMAC_KEY", "").encode("utf-8")
        if key:
            sig = hmac_sha256sums(sums_text.encode("utf-8"), key)
            zf.writestr("SHA256SUMS.sig", sig + "\n")
        else:
            zf.writestr(
                "SHA256SUMS.sig.placeholder",
                "Set AGENT_HMAC_KEY on the assessor to verify HMAC signatures (v1: SHA256SUMS only).\n",
            )
    return dest


def _host_scope_raw_basename(original: str, customer_id: str, host_id: str) -> str:
    """Map pack raw basename to a host-scoped name under out/raw/.

    Already-scoped names (``customer__host``) are left alone when they match.
    Legacy ``unix_host_<customer>.jsonl`` becomes ``unix_host_<customer>__<host>.jsonl``.
    """
    name = Path(original).name
    if "/" in name or "\\" in name or name in {".", ".."} or ".." in name:
        raise AgentIngestError(f"unsafe raw basename: {original}")
    lower = name.lower()
    # Known collector prefixes
    from pqdisco.merge import _SCOPED_PREFIXES

    for pref in _SCOPED_PREFIXES:
        if lower.startswith(pref):
            stem = Path(name[len(pref) :]).stem
            ext = Path(name).suffix or ".jsonl"
            if "__" in stem:
                cust_part, _, host_part = stem.partition("__")
                if cust_part.lower() == customer_id.lower() and host_part:
                    # Already host-scoped — keep basename but ensure safe
                    sanitize_path_id(cust_part, field="customer_id")
                    sanitize_path_id(host_part, field="host_id")
                    return f"{pref}{cust_part}__{host_part}{ext}"
            # Legacy customer-only → add host
            return host_scoped_raw_name(pref.rstrip("_") + "_", customer_id, host_id, ext=ext)
    # Unknown prefix — still confine under safe id namespace
    safe_host = sanitize_path_id(host_id, field="host_id")
    safe_cust = sanitize_path_id(customer_id, field="customer_id")
    stem = Path(name).stem
    ext = Path(name).suffix or ".jsonl"
    return f"{stem}_{safe_cust}__{safe_host}{ext}"


def ingest_agent_pack(
    zip_path: Path,
    out_base: Path,
    *,
    require_checksum: bool = True,
    require_hmac: bool | None = None,
    allow_unsigned_agents: bool = False,
) -> IngestResult:
    """Validate checksums (and optional HMAC), extract raw JSONL, record ingest metadata."""
    zip_path = zip_path.resolve()
    if not zip_path.is_file():
        raise AgentIngestError(f"pack not found: {zip_path}")

    with zipfile.ZipFile(zip_path) as zf:
        names = {n.replace("\\", "/") for n in zf.namelist()}
        if "manifest.json" not in names:
            raise AgentIngestError("pack missing manifest.json")
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        if not isinstance(manifest, dict):
            raise AgentIngestError("manifest.json must be a JSON object")

        try:
            run_id = sanitize_path_id(str(manifest.get("run_id") or ""), field="run_id")
            customer_id = sanitize_path_id(
                str(manifest.get("customer_id") or ""), field="customer_id"
            )
            host_id = sanitize_path_id(
                str(manifest.get("host_id") or manifest.get("host") or ""),
                field="host_id",
            )
        except ValueError as exc:
            raise AgentIngestError(str(exc)) from exc

        raw_members = sorted(n for n in names if n.startswith("raw/") and not n.endswith("/"))
        if not raw_members:
            raise AgentIngestError("pack contains no raw/ artifacts")
        for member in raw_members:
            # Reject zip-slip style members before extract
            rel = member.replace("\\", "/")
            if ".." in rel.split("/") or rel.startswith("/"):
                raise AgentIngestError(f"unsafe raw member path: {member}")
            if Path(rel).name != Path(member).name:
                # still ok if nested under raw/, but basename used for dest
                pass
            if "/" in Path(member).name or "\\" in Path(member).name:
                raise AgentIngestError(f"unsafe raw member basename: {member}")

        enforce_hmac = bool(require_hmac) if require_hmac is not None else False
        if require_checksum:
            if "SHA256SUMS" not in names:
                raise AgentIngestError("pack missing SHA256SUMS")
            sums = parse_sha256sums(zf.read("SHA256SUMS").decode("utf-8"))
            verify_zip_checksums(zf, sums)
        elif enforce_hmac and not allow_unsigned_agents:
            # HMAC fail-closed must not be bypassed by require_checksum=false
            if "SHA256SUMS" not in names:
                raise AgentIngestError(
                    "Agent pack HMAC required but SHA256SUMS is missing "
                    "(cannot skip checksum verification when HMAC is required)"
                )
            sums = parse_sha256sums(zf.read("SHA256SUMS").decode("utf-8"))
            verify_zip_checksums(zf, sums)

        if enforce_hmac or require_checksum:
            verify_pack_agent_hmac(
                zf,
                names,
                require_hmac=enforce_hmac,
                allow_unsigned_agents=allow_unsigned_agents,
            )

        raw_out = out_base / "raw"
        raw_out.mkdir(parents=True, exist_ok=True)
        extracted: list[Path] = []
        for member in raw_members:
            original = Path(member).name
            # Host-scope so multi-host agent packs do not overwrite each other
            dest_name = _host_scope_raw_basename(original, customer_id, host_id)
            dest = raw_out / dest_name
            # Confine write under raw_out
            if raw_out.resolve() not in dest.resolve().parents:
                raise AgentIngestError(f"raw extract escapes out/raw: {dest_name}")
            dest.write_bytes(zf.read(member))
            extracted.append(dest)

        try:
            rdir = run_dir(out_base, run_id)
        except ValueError as exc:
            raise AgentIngestError(str(exc)) from exc
        agent_manifest_path = rdir / "agent_manifest.json"
        manifest_text = json.dumps(manifest, indent=2, sort_keys=True)
        agent_manifest_path.write_text(manifest_text, encoding="utf-8")
        run_manifest_path = rdir / "manifest.json"
        if not run_manifest_path.is_file():
            run_manifest_path.write_text(manifest_text, encoding="utf-8")
        pack_copy = rdir / f"agent_{host_id}_evidence.zip"
        shutil.copy2(zip_path, pack_copy)

        profile_members = [n for n in names if n.startswith("profile/") and not n.endswith("/")]
        for member in profile_members:
            rel = member.replace("\\", "/")
            if ".." in rel.split("/"):
                raise AgentIngestError(f"unsafe profile member: {member}")
            name = Path(member).name
            if not name or name in {".", ".."}:
                continue
            prof_dest = rdir / name
            if rdir.resolve() not in prof_dest.resolve().parents:
                raise AgentIngestError(f"profile extract escapes run dir: {name}")
            prof_dest.write_bytes(zf.read(member))

    ing_path = record_agent_ingest(
        out_base,
        run_id,
        customer_id=customer_id,
        host_id=host_id,
        raw_files=[str(p) for p in extracted],
        zip_path=zip_path,
    )
    return IngestResult(
        run_id=run_id,
        customer_id=customer_id,
        host_id=host_id,
        manifest_path=run_manifest_path,
        raw_paths=extracted,
        agent_ingests_path=ing_path,
    )