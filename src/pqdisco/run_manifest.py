"""Run identity, evidence manifests, checksum packs, and readiness history."""

from __future__ import annotations

import hashlib
import io
import json
import platform
import re
import shutil
import sys
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pqdisco.schema import utc_now

# Safe path segment for run_id / host_id / customer_id (no traversal)
_SAFE_PATH_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


REQUIRED_FINDING_FIELDS = (
    "asset_id",
    "surface",
    "algorithms",
    "evidence",
    "collector",
    "customer_id",
    "run_id",
    "host_id",
    "collected_at",
    "confidence",
)


def new_run_id() -> str:
    """UTC timestamp + short uuid for unique engagement runs."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:8]}"


def sha256_file(path: Path) -> str:
    """Hash plaintext contents (decrypts PQDENC1 via the active storage store)."""
    from pqdisco.storage import read_bytes

    return hashlib.sha256(read_bytes(Path(path))).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def profile_hash(profile_path: Path | None, profile: dict[str, Any] | None = None) -> str:
    if profile_path and profile_path.is_file():
        return sha256_file(profile_path)
    if profile is not None:
        blob = json.dumps(profile, sort_keys=True, default=str).encode("utf-8")
        return sha256_bytes(blob)
    return ""


def tool_versions() -> dict[str, str]:
    versions: dict[str, str] = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "pqdisco": _pqdisco_version(),
    }
    for mod_name in ("sslyze", "paramiko", "weasyprint", "azure.identity"):
        try:
            if "." in mod_name:
                parts = mod_name.split(".")
                cur: Any = __import__(parts[0])
                for p in parts[1:]:
                    cur = getattr(cur, p)
                mod: Any = cur
            else:
                mod = __import__(mod_name)
            ver = getattr(mod, "__version__", None)
            # Some packages expose version on a submodule attribute that isn't a str
            if ver is None or not isinstance(ver, str):
                ver = "present"
            versions[mod_name] = ver
        except Exception:  # noqa: BLE001
            versions[mod_name] = "missing"
    return versions


def _pqdisco_version() -> str:
    from pqdisco import __version__

    return __version__


def sanitize_path_id(value: str, *, field: str = "id") -> str:
    """Reject path traversal / empty / unsafe ids used under out/runs/.

    ``__`` is reserved as the customer/host delimiter in host-scoped raw
    filenames, so it is never allowed inside an id.
    """
    raw = (value or "").strip()
    if not raw or not _SAFE_PATH_ID.match(raw):
        raise ValueError(f"invalid {field}: {value!r}")
    if ".." in raw or "/" in raw or "\\" in raw or "__" in raw:
        raise ValueError(f"invalid {field}: {value!r}")
    return raw


def coerce_path_id(value: str, *, field: str = "id", default: str = "unknown") -> str:
    """Return a path-safe id, collapsing reserved ``__`` and other unsafe chars.

    Prefer this for filenames derived from profile/device labels that may contain
    spaces or ``__`` (which would otherwise break ``customer__host`` parsing).
    When normalization changes the value, a short hash suffix avoids colliding
    with a different already-safe id (e.g. ``__acme`` must not become ``acme``).
    """
    import hashlib
    import re

    try:
        return sanitize_path_id(value, field=field)
    except ValueError:
        raw = (value or "").strip()
        cleaned = re.sub(r"\.\.+", ".", raw)
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", cleaned)
        while "__" in cleaned:
            cleaned = cleaned.replace("__", "-")
        cleaned = cleaned.strip("-._") or default
        # Leave room for ``-<8 hex>`` under the 128-char sanitize limit.
        if len(cleaned) > 100:
            cleaned = cleaned[:100].rstrip("-._") or default
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        candidate = f"{cleaned}-{digest}"
        try:
            return sanitize_path_id(candidate, field=field)
        except ValueError:
            return sanitize_path_id(f"{default}-{digest}", field=field)


def runs_dir(out_base: Path) -> Path:
    d = out_base / "runs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def run_dir(out_base: Path, run_id: str) -> Path:
    safe = sanitize_path_id(run_id, field="run_id")
    base = runs_dir(out_base).resolve()
    d = (base / safe).resolve()
    if base not in d.parents and d != base:
        raise ValueError(f"run_id escapes runs dir: {run_id!r}")
    d.mkdir(parents=True, exist_ok=True)
    return d


def host_scoped_raw_name(prefix: str, customer_id: str, host_id: str, *, ext: str = ".jsonl") -> str:
    """e.g. unix_host_acme__dc01.jsonl — customer id remains parseable via ``__`` split."""
    cust = sanitize_path_id(customer_id, field="customer_id")
    host = sanitize_path_id(host_id, field="host_id")
    pref = prefix if prefix.endswith("_") else f"{prefix}_"
    return f"{pref}{cust}__{host}{ext}"


def resolve_engagement_run_id(
    out_base: Path,
    customer_id: str,
    requested: str | None = None,
) -> str:
    """Shared CLI/API run id: explicit → latest_{customer} → newest ingest/manifest → new."""
    if requested:
        return sanitize_path_id(requested, field="run_id")
    cid = (customer_id or "").strip()
    root = runs_dir(out_base)
    if cid:
        latest = root / f"latest_{cid}.json"
        if latest.is_file():
            try:
                from pqdisco.fsutil import read_json

                data = read_json(latest)
                rid = str(data.get("run_id") or "").strip()
                if rid:
                    return sanitize_path_id(rid, field="run_id")
            except Exception:  # noqa: BLE001
                pass
    candidates: list[tuple[str, str]] = []
    if root.is_dir():
        for entry in root.iterdir():
            if not entry.is_dir():
                continue
            for fname in ("agent_ingests.json", "manifest.json", "agent_manifest.json"):
                path = entry / fname
                if not path.is_file():
                    continue
                try:
                    from pqdisco.fsutil import read_json

                    data = read_json(path)
                except Exception:  # noqa: BLE001
                    continue
                hosts = data.get("hosts") or []
                top_cid = str(data.get("customer_id") or "")
                if cid:
                    if top_cid and top_cid != cid:
                        continue
                    if hosts and not any(str(h.get("customer_id")) == cid for h in hosts):
                        if top_cid != cid:
                            continue
                rid = str(data.get("run_id") or entry.name).strip()
                created = str(data.get("created_at") or data.get("ingested_at") or "")
                if not created and hosts:
                    created = str(hosts[-1].get("ingested_at") or "")
                if rid:
                    candidates.append((created, rid))
                break
    if candidates:
        candidates.sort(reverse=True)
        return sanitize_path_id(candidates[0][1], field="run_id")
    return new_run_id()


def safe_report_filename(name: str, *, default: str) -> str:
    """Basename-only report artifact name (no path separators)."""
    raw = (name or "").strip() or default
    base = Path(raw).name
    if not base or base in {".", ".."} or ".." in base:
        return default
    return base


def jail_under(parent: Path, child: Path) -> Path:
    """Resolve child and ensure it stays under parent."""
    root = parent.resolve()
    target = child.resolve()
    target.relative_to(root)
    return target


def build_manifest(
    *,
    run_id: str,
    customer_id: str,
    profile_path: Path | None,
    profile: dict[str, Any],
    raw_files: list[Path],
    collectors: list[str] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    auth = profile.get("authorization") or {}
    files: list[dict[str, Any]] = []
    for path in raw_files:
        if not path.is_file():
            continue
        files.append(
            {
                "path": str(path),
                "name": path.name,
                "sha256": sha256_file(path),
                "size": path.stat().st_size,
            }
        )
    manifest: dict[str, Any] = {
        "run_id": run_id,
        "customer_id": customer_id,
        "created_at": utc_now(),
        "profile_path": str(profile_path) if profile_path else None,
        "profile_sha256": profile_hash(profile_path, profile),
        "authorization_ticket": auth.get("ticket") or auth.get("reference") or None,
        "authorization_confirmed": bool(auth.get("confirmed")),
        "tool_versions": tool_versions(),
        "collectors": collectors or [],
        "files": files,
        "file_count": len(files),
    }
    if extra:
        manifest.update(extra)
    return manifest


def write_manifest(out_base: Path, run_id: str, manifest: dict[str, Any]) -> Path:
    from pqdisco.storage import write_text

    dest = run_dir(out_base, run_id) / "manifest.json"
    write_text(dest, json.dumps(manifest, indent=2, sort_keys=True))
    # Also keep a pointer to the latest run for this customer
    cid = sanitize_path_id(str(manifest.get("customer_id") or "unknown"), field="customer_id")
    safe_rid = sanitize_path_id(str(run_id), field="run_id")
    latest = runs_dir(out_base) / f"latest_{cid}.json"
    write_text(latest, json.dumps({"run_id": safe_rid, "manifest": str(dest)}, indent=2))
    return dest


def write_evidence_zip(
    out_base: Path,
    run_id: str,
    *,
    raw_files: list[Path],
    profile_path: Path | None,
    manifest_path: Path,
    file_hashes: dict[Path, str] | None = None,
) -> Path:
    """Create evidence.zip matching the agent ingest contract (Phase 7)."""

    def _hash(path: Path) -> str:
        if file_hashes and path in file_hashes:
            return file_hashes[path]
        return sha256_file(path)

    from pqdisco.storage import read_bytes, write_bytes

    dest = run_dir(out_base, run_id) / "evidence.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", read_bytes(manifest_path))
        if profile_path and profile_path.is_file():
            zf.writestr(f"profile/{profile_path.name}", read_bytes(profile_path))
        for path in raw_files:
            if path.is_file():
                zf.writestr(f"raw/{path.name}", read_bytes(path))
        # Include a SHA256SUMS file for offline verification (plaintext digests)
        lines = []
        for path in raw_files:
            if path.is_file():
                lines.append(f"{_hash(path)}  raw/{path.name}")
        lines.append(f"{_hash(manifest_path)}  manifest.json")
        zf.writestr("SHA256SUMS", "\n".join(lines) + "\n")
    write_bytes(dest, buf.getvalue())
    return dest


def annotate_findings(
    findings: list[dict[str, Any]],
    *,
    run_id: str,
    customer_id: str,
    default_host_id: str | None = None,
    default_confidence: float = 0.8,
) -> list[dict[str, Any]]:
    """Stamp required Phase-1 contract fields onto findings."""
    out: list[dict[str, Any]] = []
    for f in findings:
        row = dict(f)
        row["run_id"] = run_id
        row["customer_id"] = customer_id or row.get("customer_id") or ""
        row.setdefault("host_id", default_host_id or row.get("host") or "unknown")
        row.setdefault("collected_at", row.get("timestamp") or utc_now())
        row.setdefault("confidence", float(row.get("confidence") or default_confidence))
        row.setdefault("evidence", {})
        row.setdefault("collector", row.get("collector") or "unknown")
        row.setdefault("surface", row.get("surface") or "unknown")
        row.setdefault("asset_id", row.get("asset_id") or "")
        # algorithm_or_protocol alias for consumers that prefer a single string
        algs = row.get("algorithms") or []
        if not isinstance(algs, list):
            algs = [str(algs)]
            row["algorithms"] = algs
        if isinstance(algs, list) and algs:
            row.setdefault("algorithm_or_protocol", ", ".join(str(a) for a in algs))
        elif "algorithm_or_protocol" not in row:
            row["algorithm_or_protocol"] = ""
        out.append(row)
    return out


def validate_finding_contract(finding: dict[str, Any]) -> list[str]:
    missing = [k for k in REQUIRED_FINDING_FIELDS if k not in finding]
    return missing


def snapshot_readiness(
    report_out: Path,
    run_id: str,
    readiness: dict[str, Any] | None = None,
) -> Path | None:
    """Write history/<run_id>_readiness.json for API history consumers."""
    safe_rid = sanitize_path_id(run_id, field="run_id")
    src = report_out / "readiness.json"
    hist = report_out / "history"
    hist.mkdir(parents=True, exist_ok=True)
    dest = hist / f"{safe_rid}_readiness.json"
    run_id = safe_rid
    from pqdisco.fsutil import atomic_write_text, read_json, read_text

    if readiness is not None:
        payload = dict(readiness)
        payload.setdefault("run_id", run_id)
        atomic_write_text(dest, json.dumps(payload, indent=2))
        return dest
    if not src.exists():
        return None
    try:
        data = read_json(src)
        if isinstance(data, dict):
            data["run_id"] = run_id
            atomic_write_text(dest, json.dumps(data, indent=2))
            return dest
        atomic_write_text(dest, read_text(src))
        return dest
    except Exception:  # noqa: BLE001
        pass
    try:
        atomic_write_text(dest, read_text(src))
    except Exception:  # noqa: BLE001
        shutil.copy2(src, dest)
    return dest


def summarize_run_manifest(
    findings: list[dict[str, Any]],
    readiness: dict[str, Any] | None = None,
) -> str | None:
    """Short markdown block for technician reports when findings carry run_id."""
    run_ids = sorted({str(f["run_id"]) for f in findings if isinstance(f, dict) and f.get("run_id")})
    if not run_ids:
        return None
    readiness = readiness or {}
    run_id = str(readiness.get("run_id") or run_ids[0])
    customer_ids = sorted(
        {str(f["customer_id"]) for f in findings if isinstance(f, dict) and f.get("customer_id")}
    )
    customer_id = ", ".join(customer_ids) if customer_ids else str(readiness.get("customer", {}).get("id") or "")

    surfaces: dict[str, int] = {}
    collectors: dict[str, int] = {}
    conf_sum = 0.0
    conf_n = 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        surf = str(f.get("surface") or "unknown")
        coll = str(f.get("collector") or "unknown")
        surfaces[surf] = surfaces.get(surf, 0) + 1
        collectors[coll] = collectors.get(coll, 0) + 1
        if f.get("confidence") is not None:
            try:
                conf_sum += float(f["confidence"])
                conf_n += 1
            except (TypeError, ValueError):
                pass

    surf_line = ", ".join(f"{k}={v}" for k, v in sorted(surfaces.items()))
    coll_line = ", ".join(f"{k}={v}" for k, v in sorted(collectors.items()))
    avg_conf = f"{conf_sum / conf_n:.2f}" if conf_n else "n/a"
    lines = [
        f"- **run_id:** `{run_id}`",
        f"- **customer_id:** {customer_id or '—'}",
        f"- **evidence items:** {len(findings)}",
        f"- **mean confidence:** {avg_conf}",
        f"- **surfaces:** {surf_line}",
        f"- **collectors:** {coll_line}",
    ]
    if readiness.get("rag"):
        lines.append(f"- **readiness (this run):** {readiness.get('rag')}")
    if len(run_ids) > 1:
        lines.append(f"- **note:** multiple run_id values in input ({len(run_ids)}); summary uses `{run_id}`")
    return "\n".join(lines)


def archive_prior_reports(report_out: Path, run_id: str) -> list[Path]:
    """Copy current HTML/MD report artifacts into history before overwrite."""
    from pqdisco.fsutil import atomic_write_bytes, read_bytes

    safe_rid = sanitize_path_id(str(run_id), field="run_id")
    hist = report_out / "history" / safe_rid
    if not report_out.exists():
        return []
    copied: list[Path] = []
    patterns = ("*.md", "*.html", "readiness.json", "cbom.json", "poam/poam.json", "pki/TRUST_ANCHORS.csv", "poam/POAM.csv")
    existing = []
    for pat in patterns:
        existing.extend(report_out.glob(pat))
    if not existing:
        return []
    hist.mkdir(parents=True, exist_ok=True)
    for path in existing:
        if path.is_file():
            dest = hist / path.name
            # Re-seal under the destination path (AAD binds relative path).
            atomic_write_bytes(dest, read_bytes(path))
            copied.append(dest)
    return copied


def collect_raw_files(raw_dir: Path, customer_id: str | None = None) -> list[Path]:
    from pqdisco.merge import belongs_to_customer

    files: list[Path] = []
    if not raw_dir.exists():
        return files
    for path in sorted(raw_dir.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in {".json", ".jsonl"}:
            continue
        name = path.name.lower()
        if name.startswith("collection_meta") or name in {"readme.json"}:
            continue
        if customer_id and not belongs_to_customer(path.name, customer_id):
            continue
        files.append(path)
    return files


def write_deliverable_zip(out_base: Path, run_id: str, report_dir: Path) -> Path:
    """Zip customer-facing report artifacts for handoff (``out/runs/<run_id>/deliverable.zip``)."""
    from pqdisco.storage import read_bytes, write_bytes

    dest = run_dir(out_base, run_id) / "deliverable.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if report_dir.is_dir():
            for path in sorted(report_dir.rglob("*")):
                if not path.is_file():
                    continue
                arc = path.relative_to(report_dir).as_posix()
                zf.writestr(arc, read_bytes(path))
    write_bytes(dest, buf.getvalue())
    return dest


def finalize_run(
    *,
    out_base: Path,
    run_id: str,
    customer_id: str,
    profile_path: Path | None,
    profile: dict[str, Any],
    collectors: list[str] | None = None,
    report_dir: Path | None = None,
    readiness: dict[str, Any] | None = None,
    manifest_extra: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Write manifest + evidence zip (+ optional readiness history). Returns artifact paths."""
    raw_dir = out_base / "raw"
    raw_files = collect_raw_files(raw_dir, customer_id)
    manifest = build_manifest(
        run_id=run_id,
        customer_id=customer_id,
        profile_path=profile_path,
        profile=profile,
        raw_files=raw_files,
        collectors=collectors,
        extra=manifest_extra,
    )
    mpath = write_manifest(out_base, run_id, manifest)
    file_hashes: dict[Path, str] = {}
    for entry in manifest.get("files") or []:
        if not isinstance(entry, dict):
            continue
        p = Path(str(entry.get("path") or ""))
        digest = str(entry.get("sha256") or "")
        if p.is_file() and digest:
            file_hashes[p] = digest
    manifest_digest = sha256_file(mpath)
    file_hashes[mpath] = manifest_digest
    zpath = write_evidence_zip(
        out_base,
        run_id,
        raw_files=raw_files,
        profile_path=profile_path,
        manifest_path=mpath,
        file_hashes=file_hashes,
    )
    artifacts: dict[str, Path] = {"manifest": mpath, "evidence_zip": zpath}
    if report_dir is not None:
        snap = snapshot_readiness(report_dir, run_id, readiness=readiness)
        if snap:
            artifacts["readiness_history"] = snap
    return artifacts
