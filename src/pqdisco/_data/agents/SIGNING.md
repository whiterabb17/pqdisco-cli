# Agent evidence signing (v1)

## Checksums (required)

Every evidence pack includes `SHA256SUMS` in GNU `sha256sum` format (`<hex>  <path>`).
`pqdisco agent ingest` verifies all listed members; mismatch → reject.

## Optional HMAC (`AGENT_HMAC_KEY`)

For a shared secret between assessor and agent packaging:

1. Set the same `AGENT_HMAC_KEY` when building packs (linux `pack_evidence.py` / orchestrator
   `build_agent_evidence_zip`) and when ingesting on the assessor.
2. Include `SHA256SUMS.sig` containing the hex HMAC-SHA256 of the **exact** `SHA256SUMS` file bytes.

If `.sig` is present and `AGENT_HMAC_KEY` is set, ingest verifies HMAC. If the key is unset, v1 uses
checksum-only verification (documented placeholder `SHA256SUMS.sig.placeholder` in customer packs).

## OpenSSL helper (optional)

```bash
export AGENT_HMAC_KEY='your-shared-secret'
hmac="$(printf '%s' "$(cat SHA256SUMS)" | openssl dgst -sha256 -hmac "$AGENT_HMAC_KEY" | awk '{print $2}')"
printf '%s\n' "$hmac" > SHA256SUMS.sig
```

Add `SHA256SUMS.sig` to the zip before returning it to the assessor.