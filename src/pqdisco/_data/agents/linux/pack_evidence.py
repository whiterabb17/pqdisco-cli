#!/usr/bin/env python3
"""Build evidence.zip from staged raw JSONL (offline linux agent)."""

from __future__ import annotations

import argparse
import json
import os
import zipfile
from pathlib import Path


def sha256_file(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--customer-id", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--host-id", required=True)
    ap.add_argument("--raw-dir", required=True, type=Path)
    ap.add_argument("-o", "--output", required=True, type=Path)
    args = ap.parse_args()

    raw_files = sorted(p for p in args.raw_dir.glob("*.jsonl") if p.is_file())
    if not raw_files:
        raise SystemExit(f"no JSONL under {args.raw_dir}")

    files_meta = []
    sums: dict[str, str] = {}
    for path in raw_files:
        rel = f"raw/{path.name}"
        digest = sha256_file(path)
        sums[rel] = digest
        files_meta.append(
            {"path": rel, "name": path.name, "sha256": digest, "size": path.stat().st_size}
        )

    manifest = {
        "run_id": args.run_id,
        "customer_id": args.customer_id,
        "host_id": args.host_id,
        "created_at": __import__("datetime").datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "agent": True,
        "collectors": ["unix.collect_host_crypto"],
        "files": files_meta,
        "file_count": len(files_meta),
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    sums["manifest.json"] = sha256_bytes(manifest_bytes)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.output, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", manifest_bytes)
        for path in raw_files:
            zf.write(path, arcname=f"raw/{path.name}")
        lines = [f"{d}  {rel}" for rel, d in sorted(sums.items())]
        zf.writestr("SHA256SUMS", "\n".join(lines) + "\n")
        key = os.environ.get("AGENT_HMAC_KEY", "").encode("utf-8")
        if key:
            import hmac
            import hashlib

            body = "\n".join(lines) + "\n"
            sig = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
            zf.writestr("SHA256SUMS.sig", sig + "\n")
        else:
            zf.writestr(
                "SHA256SUMS.sig.placeholder",
                "Set AGENT_HMAC_KEY on assessor for HMAC verify (v1: SHA256SUMS only).\n",
            )
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())