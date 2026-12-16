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

    bundle_id = None
    for cand in (
        Path(__file__).resolve().parent.parent.parent / "BUNDLE.json",
        Path(__file__).resolve().parent.parent / "BUNDLE.json",
        Path("BUNDLE.json"),
    ):
        if cand.is_file():
            try:
                bundle_id = json.loads(cand.read_text(encoding="utf-8")).get("bundle_id")
            except (OSError, json.JSONDecodeError, TypeError):
                bundle_id = None
            break

    manifest = {
        "run_id": args.run_id,
        "customer_id": args.customer_id,
        "host_id": args.host_id,
        "bundle_id": bundle_id,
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
        body = "\n".join(lines) + "\n"
        zf.writestr("SHA256SUMS", body)
        # Prefer ECDSA P-384 (openssl) when signing_key.pem is present; else legacy HMAC.
        key_path = Path(os.environ.get("AGENT_ECDSA_PRIVATE_KEY_FILE") or "")
        if not key_path.is_file():
            # Bundle layout: signing_key.pem at zip root; this file is agent/linux/pack_evidence.py
            here = Path(__file__).resolve()
            for cand in (
                here.parent.parent.parent / "signing_key.pem",
                here.parent.parent / "signing_key.pem",
                Path("signing_key.pem"),
            ):
                if cand.is_file():
                    key_path = cand
                    break
        if key_path.is_file():
            import subprocess
            import tempfile

            with tempfile.NamedTemporaryFile(delete=False) as tf:
                tf.write(body.encode("utf-8"))
                sums_tmp = tf.name
            sig_tmp = sums_tmp + ".sig"
            try:
                subprocess.run(
                    [
                        "openssl",
                        "dgst",
                        "-sha384",
                        "-sign",
                        str(key_path),
                        "-out",
                        sig_tmp,
                        sums_tmp,
                    ],
                    check=True,
                    capture_output=True,
                )
                zf.writestr("SHA256SUMS.ecdsa", Path(sig_tmp).read_bytes())
                zf.writestr("SHA256SUMS.ecdsa.alg", "ECDSA-P384-SHA384\n")
            finally:
                Path(sums_tmp).unlink(missing_ok=True)
                Path(sig_tmp).unlink(missing_ok=True)
        else:
            key = os.environ.get("AGENT_HMAC_KEY", "").encode("utf-8")
            if key:
                import hmac
                import hashlib

                sig = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
                zf.writestr("SHA256SUMS.sig", sig + "\n")
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())