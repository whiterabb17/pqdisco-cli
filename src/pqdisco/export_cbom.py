"""Export scored findings to a CycloneDX-oriented CBOM JSON."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _bom_ref(finding: dict[str, Any]) -> str:
    return f"crypto-{finding.get('asset_id') or uuid.uuid4().hex[:12]}"


def finding_to_component(finding: dict[str, Any]) -> dict[str, Any]:
    algs = finding.get("algorithms") or ["unknown"]
    if not isinstance(algs, list):
        algs = [str(algs)]
    alg_str = ",".join(str(a) for a in algs)
    props: list[dict[str, str]] = [
        {"name": "pqdisco:host", "value": str(finding.get("host", ""))},
        {"name": "pqdisco:surface", "value": str(finding.get("surface", ""))},
        {"name": "pqdisco:posture", "value": str(finding.get("posture", "unknown"))},
        {"name": "pqdisco:collector", "value": str(finding.get("collector", ""))},
        {"name": "pqdisco:algorithms", "value": alg_str},
    ]
    if finding.get("run_id"):
        props.append({"name": "pqdisco:run_id", "value": str(finding.get("run_id"))})
    if finding.get("customer_id"):
        props.append({"name": "pqdisco:customer_id", "value": str(finding.get("customer_id"))})
    if finding.get("confidence") is not None:
        props.append({"name": "pqdisco:confidence", "value": str(finding.get("confidence"))})
    if finding.get("algorithm_or_protocol"):
        props.append(
            {
                "name": "pqdisco:algorithm_or_protocol",
                "value": str(finding.get("algorithm_or_protocol")),
            }
        )
    name = f"{finding.get('surface', 'crypto')}:{','.join(str(a) for a in algs[:3])}"
    comp: dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": _bom_ref(finding),
        "name": name[:200],
        "description": finding.get("reason") or finding.get("next_action") or "",
        "properties": props,
    }
    # Lightweight cryptoProperties-inspired block (CycloneDX-oriented, not full registry validation)
    family = "unknown"
    joined = " ".join(algs).lower()
    if any(x in joined for x in ("ml-kem", "mlkem", "kyber")):
        family = "ml-kem"
    elif any(x in joined for x in ("ml-dsa", "mldsa", "dilithium")):
        family = "ml-dsa"
    elif "aes" in joined:
        family = "aes"
    elif "rsa" in joined:
        family = "rsa"
    elif any(x in joined for x in ("ecdsa", "ecdh", "p-256", "p-384", "x25519", "ed25519")):
        family = "ecc"
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    algo_props: dict[str, Any] = {
        "parameterSetIdentifier": alg_str[:128],
        "executionEnvironment": finding.get("surface"),
        "implementationPlatform": finding.get("host"),
        "pqdiscoFamily": family,
        "pqdiscoPosture": finding.get("posture"),
        "pqdiscoAlgorithms": alg_str[:256],
    }
    for ev_key in (
        "tls_version",
        "cipher",
        "key_size",
        "kex",
        "min_tls_version",
        "openssl_version",
    ):
        if ev_key in evidence and evidence[ev_key] is not None:
            algo_props[f"pqdiscoEvidence_{ev_key}"] = str(evidence[ev_key])[:256]
    if finding.get("run_id"):
        algo_props["pqdiscoRunId"] = str(finding.get("run_id"))
    if finding.get("customer_id"):
        algo_props["pqdiscoCustomerId"] = str(finding.get("customer_id"))
    comp["cryptoProperties"] = {
        "assetType": "algorithm",
        "algorithmProperties": algo_props,
    }
    return comp


def export_cbom(findings: list[dict[str, Any]], out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqdisco",
                        "version": "0.1.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": "pqdisco",
                "version": "0.1.0",
            },
        },
        "components": [finding_to_component(f) for f in findings],
    }
    from pqdisco.storage import write_text

    write_text(out_path, json.dumps(doc, indent=2))
    return out_path
