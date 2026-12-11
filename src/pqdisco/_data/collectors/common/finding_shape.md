# Host collector finding shape

Each JSONL line is one finding object aligned with `pqdisco.schema.make_finding`.

## Required contract fields

| Field | Meaning |
|-------|---------|
| `asset_id` | Stable 16-char SHA-256 prefix of `host\|surface\|key` |
| `host` | Short hostname |
| `host_id` | Same as host unless overridden by orchestrator |
| `surface` | One of: `cert`, `tls`, `ssh`, `config`, `lib`, `cloud`, `vendor`, `host`, `unknown` |
| `algorithms` | String array of crypto/protocol tokens |
| `algorithm_or_protocol` | Comma-joined `algorithms` for agents/UI |
| `evidence` | Object with paths, excerpts, versions (no secrets) |
| `collector` | e.g. `windows.Collect-HostCrypto`, `unix.collect_host_crypto` |
| `collected_at` | UTC ISO-8601 (`Z`) |
| `timestamp` | Legacy alias of `collected_at` |
| `confidence` | 0–1 float (inventory certainty) |
| `customer_id` | Engagement id (may be empty at collect time) |
| `run_id` | Engagement run id (may be empty at collect time) |

## Optional / scoring fields

Added later by merge/score (`posture`, `rule_ids`, etc.) — not required at collect time.

## Windows vs Unix

- **Windows**: `Add-Finding` in PowerShell mirrors the Python helper field names.
- **Unix**: `collect_host_crypto.py` calls `make_finding` directly.

Use `pqdisco collect --self-test` to emit golden-shaped synthetic host findings without running OS collectors.