# Agent evidence signing

## Checksums (required)

Every evidence pack includes `SHA256SUMS` in GNU `sha256sum` format (`<hex>  <path>`).
`pqdisco agent ingest` verifies all listed members; mismatch → reject.

## ECDSA P-384 / SHA-384 (preferred)

`pqdisco agent bundle` embeds a per-bundle **ECDSA P-384** private key as `signing_key.pem`
and stores the public key under `out/agent-keys/<bundle_id>.pub.pem` on the assessor.

- **Linux** (`pack_evidence.py`): `openssl dgst -sha384 -sign signing_key.pem`
- **Windows** (`Collect-Agent.ps1`): `ECDsaCng` / `ECDsa.SignData(..., SHA384)`

The pack includes binary `SHA256SUMS.ecdsa` (DER signature). Ingest verifies against the
matching public key. Set `agent.require_signature: true` on the profile to fail closed when
the signature is missing.

Algorithm is agile for a later ML-DSA swap; today the alg string is `ECDSA-P384-SHA384`.

## Legacy HMAC (`AGENT_HMAC_KEY`)

Optional shared-secret HMAC-SHA256 of `SHA256SUMS` bytes → `SHA256SUMS.sig`. Used when no
ECDSA key is present. Prefer ECDSA for new engagements.
