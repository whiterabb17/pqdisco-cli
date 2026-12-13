# Usage guide

This guide walks through one engagement from an empty folder to the customer deliverables.
Run `pqdisco <command> --help` for every flag.

## 1. Install and check the machine

```bash
pip install "pqdisco[remote,snmp]"     # add ,azure for the Azure collector
pqdisco doctor --fix                   # installs missing optional tools (sslyze, paramiko, acdi, testssl.sh, OpenSSL)
```

`doctor` reports each check as `ok`, `warn` or `fail`. Without `--fix` it asks before changing
anything; `--no-fix` only reports. See [tool-inventory.md](tool-inventory.md) for what each
optional tool adds.

Run outside a workspace, `--fix` puts acdi and testssl.sh in the per-user data folder's
`third_party/`, which every workspace falls back to. Run inside a workspace, it installs into that
workspace's `third_party/` instead.

## 2. Create a workspace and a customer profile

```bash
mkdir acme && cd acme
pqdisco init
cp profiles/customer_profile.example.yaml profiles/acme.yaml
```

Edit `profiles/acme.yaml`:

- `customer:`: id, name and contacts. `customer.id` scopes every output file.
- `devices[]`: every in-scope IP or hostname, with `role`, `vendor`, `product`, `version`,
  `criticality` and `probes`. TLS and SSH targets and vendor checks are derived from this list.
- `authorization:`: the change or SoW reference in `ticket`, then `confirmed: true` once written
  authorization exists. Active steps refuse to run until it is set.
- `authorization.checklist`: opt-in switches for IKE probing, read-only appliance APIs and SNMPv3.
  Each also needs the per-device setting described in the example profile.
- Secrets never go in the YAML. Put the **name** of an environment variable in `credential_env`,
  `auth_env` / `priv_env` or `api_token_env`.

Check it:

```bash
pqdisco doctor --profile profiles/acme.yaml
```

## 3. Rehearse, then run

```bash
pqdisco engage --profile profiles/acme.yaml --dry-run --skip-doctor   # no probes, no host collection
pqdisco engage --profile profiles/acme.yaml
```

`engage` runs doctor first and stops on any `fail` unless you pass `--force`. It then runs
collect, probe, optionally Azure, score and report, and packages the run:

```
out/
  raw/                       collector and probe JSONL (customer-scoped file names)
  scored/                    merged and rule-annotated findings
  report/<customer>/         executive + technician reports, inventory, CBOM, config snippets
  runs/<run_id>/
    manifest.json
    evidence.zip             raw evidence with SHA256SUMS
    deliverable.zip          customer-facing reports
```

## 4. Individual steps

| Step | Command |
|------|---------|
| Host collectors (local, agent, WinRM, SSH) | `pqdisco collect --profile profiles/acme.yaml` |
| Active TLS / SSH probes | `pqdisco probe --profile profiles/acme.yaml [--depth deep]` |
| One-off probe | `pqdisco probe --host www.acme.example --port 443` |
| Azure posture | `pqdisco azure --profile profiles/acme.yaml` |
| Merge and score | `pqdisco score --customer acme-corp` |
| Reports | `pqdisco report --profile profiles/acme.yaml` |
| Everything except packaging | `pqdisco all --profile profiles/acme.yaml` |

If you run the steps separately, pass the same `--run-id` to `collect`, `score` and `report`
(`probe` and `azure` do not take one).

`--depth deep` needs sslyze importable by the Python that runs pqdisco; otherwise probes fall back
to the standard library. `collect --self-test` writes synthetic findings without touching the host,
which is useful for checking the pipeline.

## 5. Air-gapped hosts (offline agent)

For hosts you cannot reach, mark them `collection: agent` in `devices[]`, then:

```bash
pqdisco agent bundle --platform all -o bundles/acme       # acme_windows.zip and acme_linux.zip
# the customer runs the agent and returns evidence.zip
pqdisco agent ingest evidence.zip --profile profiles/acme.yaml
pqdisco engage --profile profiles/acme.yaml --run-id <RUN_ID>
```

Ingest checks every file against `SHA256SUMS` and, when `agent.require_hmac` is on (the default
once any device uses the agent), the HMAC signature keyed by `AGENT_HMAC_KEY`. The bundle includes
step-by-step instructions for the customer.

## 6. Reports

`pqdisco report --profile` writes:

- an **executive** report with an overall green / amber / red rating;
- a **technician** report with mitigation and migration steps, config snippets for Schannel,
  sshd and web servers, and network isolation guidance;
- an inventory report and a CycloneDX CBOM.

Branding (colours, logo, contact details) comes from `reporting:` in the profile. The built-in
HTML shell is used unless a theme plugin is installed. PDF output and extra report sections come
from plugins; see [plugin-contract.md](plugin-contract.md).

## Environment variables

| Variable | Purpose |
|----------|---------|
| `PQDISCO_HOME` | Workspace directory (otherwise the current folder or a per-user data folder) |
| `PQDISCO_DISABLE_PLUGINS` | `1` ignores all installed plugins |
| `PQDISCO_SUBPROCESS_TIMEOUT` | Seconds before each host collector or acdi scan is stopped; default 600, `0` for no limit. Probes, Azure and vendor checks are not capped as a whole; they use per-target timeouts. |
| `PQDISCO_PYTHON_ROOTS` | Extra folders `doctor` searches for a Python 3.14 interpreter (separated like `PATH`) |
| `ACDI_PATH` | Path to the acdi binary |
| `AGENT_HMAC_KEY` | Shared key for signing and verifying agent evidence packs |
| `WINRM_USER`, `WINRM_PASSWORD` | Default WinRM credentials (per-device `username` + `credential_env` take precedence) |
| `SSH_USER`, `SSH_PASSWORD`, `SSH_KEY_PATH` | Default SSH credentials for remote collection and jump hosts |

## Protocol probe lab (Docker)

For repeatable TLS / SSH / SNMPv3 / IKE probing without customer gear, use the in-tree Docker lab:

```bash
pip install -e ".[dev,remote,snmp]"
./lab/scripts/lab.sh init && ./lab/scripts/lab.sh smoke
# Windows: .\lab\scripts\lab.ps1 init ; .\lab\scripts\lab.ps1 smoke
```

See [lab/README.md](../lab/README.md). Host mode probes `127.0.0.1` mapped ports; optional
`client-probe` runs pqdisco inside the compose network. Appliance, agent, Azure/HSM, and UI
verification stay in the Enterprise `docs/LIVE_TESTING.md` matrix.

## Enterprise-only surfaces

Firmware LMS/XMSS/CMS scanning, CI/CD signing discovery, and HSM inventory are **not** in this
package. They ship in PQDisco Enterprise as license features `firmware_signing`, `cicd_signing`,
and `hsm`. Live verification for those and for appliance adapters is tracked in the Enterprise
`docs/LIVE_TESTING.md` matrix. Acceptance tickets for remaining thin spots (agent signing,
`live_verified` scoring, seal bypasses, Playwright) live in Enterprise
`docs/TODO-hardening-closeout.md` (HC-* IDs).
