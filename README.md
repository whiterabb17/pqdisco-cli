# pqdisco

**Post-quantum cryptography discovery, CBOM, and CNSA 2.0 readiness scoring for authorized assessments.**

`pqdisco` inventories the cryptography an organisation actually runs — TLS and SSH endpoints,
certificate stores and PKI, VPN and firewall appliances, Windows Server / IIS, Wi-Fi / 802.1X,
backup products, cloud posture and network gear — scores every finding against NSA CNSA 2.0 /
NIST PQC guidance, and produces:

1. a **CBOM** (CycloneDX-style `cbom.json`) and a technical Markdown / HTML inventory,
2. an **Executive Green / Amber / Red** cryptographic and quantum-readiness report, and
3. a **Technician mitigation & migration pack** (per-device backlog, playbooks, config snippets),

plus `readiness.json` for dashboards and a chain-of-custody evidence zip per engagement.

> Use pqdisco only on systems you are authorized to assess. Profile-driven probes and remote
> collection refuse to run until the customer profile records written authorization.

## Install

Python 3.14 or newer.

```bash
pip install pqdisco                 # core CLI
pip install "pqdisco[remote]"       # + WinRM / SSH remote host inventory (pywinrm, paramiko)
pip install "pqdisco[azure]"        # + Azure posture collector
pip install "pqdisco[snmp]"         # + SNMPv3 sysDescr checks (pysnmp)
```

For deep TLS probes (`pqdisco probe --depth deep`), sslyze must be importable by the same Python
that runs pqdisco. `pqdisco doctor --fix` detects a missing sslyze (or one installed under a
different Python) and installs it with pip. sslyze is AGPL-3.0, so it is installed on your machine and never
bundled with pqdisco.

From a checkout: `pip install -e ".[dev]"` (see [CONTRIBUTING.md](CONTRIBUTING.md)).
Helper scripts: `scripts/install_windows.ps1`, `scripts/install_linux.sh`.

## Quick start

```bash
mkdir acme-engagement && cd acme-engagement
pqdisco init                                   # profiles/, out/, targets.yaml in this directory
cp profiles/customer_profile.example.yaml profiles/acme.yaml
#   edit customer:, devices[] (every in-scope IP/host), authorization.ticket + confirmed: true
pqdisco doctor --profile profiles/acme.yaml    # add --fix to install missing optional tools
pqdisco engage --profile profiles/acme.yaml --dry-run --skip-doctor   # rehearsal, no probes
pqdisco engage --profile profiles/acme.yaml    # full run
```

Results land in `out/report/<customer>/` and `out/runs/<run_id>/{evidence,deliverable}.zip`.

### Workspace

Rules, collectors, agent scripts and example profiles ship **inside the package**. Your engagement
data lives in a **workspace**, resolved in this order:

1. `$PQDISCO_HOME`, if set;
2. the current directory, if it contains `profiles/` or `out/`;
3. a per-user data directory (`%LOCALAPPDATA%\pqdisco`, `~/Library/Application Support/pqdisco`,
   or `$XDG_DATA_HOME/pqdisco`).

The workspace holds `profiles/`, `out/` and `third_party/bin/` (optional external tools).

## Commands

| Command | What it does |
|---------|--------------|
| `pqdisco init` | Create a workspace with example profiles and `out/` folders |
| `pqdisco doctor [--fix]` | Check Python, packages, collectors, rules, external tools, plugins and the profile |
| `pqdisco collect` | Run the local OS collectors, vendor fingerprinting and optional WinRM/SSH remote inventory |
| `pqdisco probe` | Active TLS / SSH probes for every target derived from the profile (`--depth deep` uses sslyze/paramiko) |
| `pqdisco azure` | Azure posture (Key Vault, App Service, Front Door, App Gateway, VPN, Storage, SQL, Entra apps) |
| `pqdisco score` | Merge raw JSONL, apply CNSA / unsupported-equipment / vendor-roadmap rules |
| `pqdisco report` | CBOM, Markdown/HTML inventory and, with `--profile`, the executive + technician reports |
| `pqdisco all` | collect → probe → (azure) → score → report |
| `pqdisco engage` | Doctor preflight → `all` → evidence and deliverable zips under `out/runs/<run_id>/` |
| `pqdisco agent bundle` / `ingest` | Offline agent zips for air-gapped hosts, and checksum/HMAC-verified evidence ingest |

Run `pqdisco <command> --help` for every flag. The [usage guide](docs/usage.md) walks through a
full engagement; [docs/discovery-matrix.md](docs/discovery-matrix.md) maps surfaces to collectors.

## What gets scored

Rule files ship in `pqdisco/_data/rules/`:

- `cnsa_algorithms.yaml` — algorithm / protocol posture (`ok`, `interim_cnsa1`, `remove`, …)
- `unsupported_equipment.yaml` — end-of-life or PQC-incapable OS, appliances and apps
- `vendor_roadmaps.yaml` and `platform_capabilities.yaml` — vendor version gates and PQ capability

## Plugins

pqdisco discovers extensions through Python entry points (`pqdisco.cli_commands`,
`pqdisco.report_exporters`, `pqdisco.report_sections`, `pqdisco.report_themes`,
`pqdisco.pdf_renderers`, `pqdisco.doctor_checks`). Any installed distribution can add commands,
report artifacts, report sections, an HTML theme, PDF output or doctor checks. The contract is
versioned with pqdisco under SemVer — see [docs/plugin-contract.md](docs/plugin-contract.md).
Set `PQDISCO_DISABLE_PLUGINS=1` to run without any plugins.

## Enterprise edition

PQDisco Enterprise is a separately licensed commercial edition and local web UI built on this
CLI. It adds a POA&M tracker, drift and continuous monitoring, vendor-assurance and PKI
roots-of-trust packs, branded PDF reports, and a browser-based workflow. It runs as its own
`pqdisco-enterprise` command, which loads this CLI; `pqdisco` itself never loads enterprise code
and contains no licensing logic. The `poam` and `ui` commands listed by `pqdisco --help` are
placeholders that print a short notice. Everything in this repository stays free and open source
under Apache-2.0.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability and
[docs/security-model.md](docs/security-model.md) for the operator threat model and built-in
controls (authorization gate, customer scoping, secret redaction, agent pack verification).

## Contributing

Contributions are welcome — please read [CONTRIBUTING.md](CONTRIBUTING.md) (commits need a DCO
`Signed-off-by` line) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). Optional external tools
(acdi, sslyze, testssl.sh, OpenSSL) are not bundled and keep their own licenses; see
[docs/tool-inventory.md](docs/tool-inventory.md).
