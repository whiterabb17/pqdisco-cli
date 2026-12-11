# Generic remove / strengthen — $host ($host_id)

- **Surface:** $surface
- **Posture:** $posture
- **Run:** $run_id
- **Issue:** $issue
- **Evidence (current):** $evidence_json

## Target

1. Eliminate or replace the flagged classical algorithm / protocol.
2. Prefer CNSA 1.0 interim (P-384 / RSA-3072) where PQC is not yet available.
3. Prefer CNSA 2.0 / NIST PQC (ML-KEM / ML-DSA) or hybrid where stacks support it.
4. Re-run `pqdisco all --profile <customer.yaml>` after change.

DO NOT apply blindly — this is a change-ticket aid, not an auto-remediation.
