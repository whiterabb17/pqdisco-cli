# IIS HTTPS / TLS strengthening — $host ($host_id)

- **Posture:** $posture
- **Run:** $run_id
- **Issue:** $issue
- **Evidence:** $evidence_json

## Target

1. Ensure site bindings use a cert with RSA >= 3072 or ECDSA P-384 (interim) / ML-DSA when ready.
2. Disable TLS 1.0/1.1 at Schannel (see `schannel_disable_legacy_tls.ps1`).
3. Prefer TLS 1.3; enable hybrid PQ KEX on Server 2025+ via Schannel policy when available.
4. Remove weak cipher suites from the OS cipher order (affects IIS).

## Validate

```text
pqdisco probe --profile <customer.yaml>
# or openssl s_client -connect <host>:443 -tls1_3
```

DO NOT apply blindly — change-ticket and rollback plan required.
