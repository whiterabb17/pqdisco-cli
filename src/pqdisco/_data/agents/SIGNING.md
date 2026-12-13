# Agent evidence signing

## Checksums (required)

Every evidence pack includes `SHA256SUMS` in GNU `sha256sum` format (`<hex>  <path>`).
`pqdisco agent ingest` verifies all listed members; mismatch → reject.

## ECDSA P-384 / SHA-384 (preferred)

`pqdisco agent bundle` embeds a per-bundle **ECDSA P-384** private key as `signing_key.pem`
and stores the public key under `out/agent-keys/<bundle_id>.pub.pem` on the assessor.

- **Linux** (`pack_evidence.py`): `openssl dgst -sha384 -sign signing_key.pem` → DER
- **Windows** (`Collect-Agent.ps1`), in order:
  1. **openssl** (preferred) — DER; works on Windows PowerShell 5.1 when openssl is on PATH
  2. **PowerShell 7+** — `ECDsa.ImportFromPem` + `SignData(..., SHA384)` → IEEE P1363
  3. **PowerShell 5.1 native** — PKCS#8 PEM → `CngKey.Import(Pkcs8PrivateBlob)` → `ECDsaCng.SignHash(SHA384)` → IEEE P1363

Ingest accepts **DER or P1363** for P-384 (`agent_ops.verify_ecdsa_p384_signature`).

The pack includes binary `SHA256SUMS.ecdsa` plus `SHA256SUMS.ecdsa.alg` (`ECDSA-P384-SHA384`).
Set `agent.require_signature: true` on the profile to fail closed when the signature is missing.

### Fail-closed (Windows)

If `signing_key.pem` (or `AGENT_ECDSA_PRIVATE_KEY_FILE`) is present and every ECDSA path
fails, `Collect-Agent.ps1` **exits with an error** unless `AGENT_HMAC_KEY` is set (legacy
fallback below). Do not ship unsigned packs when a signing key was bundled.

Algorithm is agile for a later ML-DSA swap; today the alg string is `ECDSA-P384-SHA384`.

## Legacy HMAC (`AGENT_HMAC_KEY`)

Optional shared-secret HMAC-SHA256 of `SHA256SUMS` bytes → hex digest in `SHA256SUMS.sig`.

- **Linux**: used when no ECDSA key file is present.
- **Windows**: same, and also as fallback when ECDSA fails but `AGENT_HMAC_KEY` is set.

Prefer ECDSA for new engagements.

## Smoke matrix

See `scripts/agent_signing_smoke.ps1` (Windows) — documents / exercises:

| Mode | Requirement | Expected pack members |
|------|-------------|------------------------|
| PS 5.1 + openssl | openssl on PATH | `SHA256SUMS.ecdsa` (DER) |
| PowerShell 7 | pwsh + .NET ImportFromPem | `SHA256SUMS.ecdsa` (P1363) |
| PS 5.1 native CNG | no openssl; Windows PowerShell 5.1 | `SHA256SUMS.ecdsa` (P1363) |
| HMAC-only | `AGENT_HMAC_KEY`, no signing key | `SHA256SUMS.sig` |
| Fail-closed | signing key present, ECDSA forced fail, no HMAC | non-zero exit |
