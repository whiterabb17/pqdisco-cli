<p align="center">
  <img src="docs/brand/pqdisco-logo-active.jpg" alt="PQDisco" width="220" />
</p>

<h1 align="center">pqdisco</h1>

<p align="center">
  <strong>Post-quantum cryptography discovery · CBOM · CNSA 2.0 readiness</strong><br />
  Authorized assessments only
</p>

<p align="center">
  <a href="#what-you-get">What you get</a> ·
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#workspace">Workspace</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#what-gets-scored">Scoring</a> ·
  <a href="#plugins">Plugins</a> ·
  <a href="#enterprise-ui-in-development">Enterprise UI</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#security">Security</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="#license">License</a>
</p>

---

`pqdisco` inventories the cryptography an organisation actually runs (TLS and SSH endpoints, certificate stores and PKI, VPN and firewall appliances, Windows Server / IIS, Wi-Fi / 802.1X, backup products, cloud posture, and network gear), then scores every finding against **NSA CNSA 2.0** and **NIST PQC** guidance.

From a customer profile you get a CycloneDX CBOM, executive and technician reports, machine-readable readiness scores, and a chain-of-custody evidence zip. Probes and remote collection refuse to run until the profile records written authorization.

```bash
pip install pqdisco
pqdisco init
pqdisco create acme --name "Acme Corporation" --non-interactive
# set authorization in profiles/acme.yaml, then:
pqdisco engage --profile profiles/acme.yaml --dry-run
```

---

## What you get

| Artifact | Description |
|---|---|
| **CBOM** | CycloneDX-style `cbom.json` plus technical Markdown / HTML inventory |
| **Executive report** | Green / amber / red cryptographic and quantum-readiness posture |
| **Technician pack** | Per-device backlog, playbooks, config snippets |
| **`readiness.json`** | Scores for dashboards and automation |
| **Evidence zip** | Chain-of-custody pack per engagement (`out/runs/<run_id>/`) |

---

## Install

Python **3.14** or newer.

```bash
pip install pqdisco                 # core CLI
pip install "pqdisco[remote]"       # + WinRM / SSH remote host inventory
pip install "pqdisco[azure]"        # + Azure posture collector
pip install "pqdisco[snmp]"         # + SNMPv3 sysDescr checks
```

Optional external tools (**acdi**, **sslyze**, **testssl.sh**, **OpenSSL**) are not bundled with the wheel. `pqdisco doctor` reports what the host is missing; `pqdisco doctor --fix` (or answering `y` at the prompt) installs each one with the platform-correct path: pip for sslyze, a SHA-256-verified release binary for acdi, a pinned git clone for testssl.sh, and winget / Homebrew / apt / dnf / … for OpenSSL. See [`docs/tool-inventory.md`](docs/tool-inventory.md).

| Path | Notes |
|---|---|
| From a checkout | `pip install -e ".[dev]"` — see [CONTRIBUTING.md](CONTRIBUTING.md) |
| Windows helper | `scripts/install_windows.ps1` |
| Linux helper | `scripts/install_linux.sh` |

---

## Quick start

```bash
mkdir acme-engagement && cd acme-engagement
pqdisco init                                   # profiles/, out/, targets.yaml

# Interactive (TTY): prompts for name, ticket, devices, …
pqdisco create acme

# Or non-interactive (scripts / CI):
pqdisco create acme \
  --name "Acme Corporation" \
  --ticket "CHG-1234" \
  --device "name=fw01,host=192.0.2.1,role=firewall,tls=true,ssh=true" \
  --non-interactive

# After written authorization: set confirmed in the YAML (or pass --confirmed)
pqdisco doctor --profile profiles/acme.yaml    # add --fix for optional tools
pqdisco engage --profile profiles/acme.yaml --dry-run --skip-doctor
pqdisco engage --profile profiles/acme.yaml    # full run
```

Results land in:

- `out/report/<customer>/`
- `out/runs/<run_id>/{evidence,deliverable}.zip`

Full walkthrough: [`docs/usage.md`](docs/usage.md). Surface map: [`docs/discovery-matrix.md`](docs/discovery-matrix.md).

---

## Workspace

Rules, collectors, agent scripts, and example profiles ship inside the package. Engagement data lives in a **workspace**, resolved in this order:

1. `$PQDISCO_HOME`, if set
2. Current directory, if it contains `profiles/` or `out/`
3. Per-user data directory (`%LOCALAPPDATA%\pqdisco`, `~/Library/Application Support/pqdisco`, or `$XDG_DATA_HOME/pqdisco`)

The workspace holds `profiles/`, `out/`, and optional `third_party/bin/` for external tools.

---

## Commands

| Command | What it does |
|---|---|
| `pqdisco init` | Create a workspace with example profiles and `out/` folders |
| `pqdisco create <id>` | Create `profiles/<id>.yaml` (interactive prompts, or flags / `--non-interactive`) |
| `pqdisco doctor [--fix]` | Check host health; `--fix` auto-installs missing acdi / sslyze / testssl.sh / OpenSSL |
| `pqdisco collect` | Local OS collectors, vendor fingerprinting, optional WinRM/SSH inventory |
| `pqdisco probe` | Active TLS / SSH probes for every profile-derived target (`--depth deep` → sslyze/paramiko) |
| `pqdisco azure` | Azure posture (Key Vault, App Service, Front Door, App Gateway, VPN, Storage, SQL, Entra apps) |
| `pqdisco score` | Merge raw JSONL; apply CNSA / unsupported-equipment / vendor-roadmap rules |
| `pqdisco report` | CBOM, Markdown/HTML inventory; with `--profile`, executive + technician reports |
| `pqdisco all` | collect → probe → (azure) → score → report |
| `pqdisco engage` | Doctor preflight → `all` → evidence & deliverable zips under `out/runs/<run_id>/` |
| `pqdisco agent bundle` / `ingest` | Offline agent zips for air-gapped hosts; checksum/HMAC-verified ingest |

Run `pqdisco <command> --help` for every flag.

---

## What gets scored

Rule files ship in `pqdisco/_data/rules/`:

| Rule set | Role |
|---|---|
| `cnsa_algorithms.yaml` | Algorithm / protocol posture (`ok`, `interim_cnsa1`, `remove`, …) |
| `unsupported_equipment.yaml` | EOL or PQC-incapable OS, appliances, apps |
| `vendor_roadmaps.yaml` | Vendor version gates |
| `platform_capabilities.yaml` | Platform PQ capability flags |

---

## Plugins

pqdisco discovers extensions through Python entry points:

- `pqdisco.cli_commands`
- `pqdisco.report_exporters`
- `pqdisco.report_sections`
- `pqdisco.report_themes`
- `pqdisco.pdf_renderers`
- `pqdisco.doctor_checks`

Any installed distribution can add commands, report artifacts, sections, an HTML theme, PDF output, or doctor checks. The contract is versioned with pqdisco under SemVer. See [`docs/plugin-contract.md`](docs/plugin-contract.md).

Set `PQDISCO_DISABLE_PLUGINS=1` to run without plugins.

---

## Enterprise UI (in development)

A **PQDisco Enterprise UI** is in development: a local browser console that drives this CLI for teams that want a shared workspace instead of (or in addition to) the terminal.

It is optional. Discovery, scoring, CBOM, and evidence already ship in this Apache-2.0 package. The UI sits on top of the same engine so scripts, CI, and console-driven runs stay on one path.

### Purpose

`pqdisco` fits operators who run authorized engagements from a shell or pipeline. The UI targets teams that need the same CNSA 2.0 / NIST PQC inventory, but with:

- a guided Setup → Assessment → Evidence → Reports flow
- green / amber / red readiness across customers and runs in one place
- a remediation backlog with owners and due dates
- drift checks so posture is comparable between visits
- executive and technician packs (and later branded PDFs) from the same scored evidence

Engagements still run only on infrastructure you are authorized to assess. The UI is a local orchestrator. It is not a SaaS that ships your crypto inventory to a third party.

### How it builds on the CLI

The dependency is one-way. The UI loads and calls `pqdisco`. This repository never depends on the UI.

```text
┌──────────────────────────────────────┐
│  Enterprise UI  (in development)     │  browser console · shared workspace
└──────────────────┬───────────────────┘
                   │ drives
┌──────────────────▼───────────────────┐
│  pqdisco  (this repository)          │  collect · probe · score · report · evidence
└──────────────────────────────────────┘
```

1. Profiles, `doctor`, `engage`, CBOM, `readiness.json`, and evidence zips remain the source of truth.
2. The UI registers through `pqdisco.plugins`, so artifacts stay compatible with automation you already run.
3. Reserved `poam` / `ui` stubs in `--help` point ahead to the console; they are not required for CLI use.

### What the UI is meant to add

| Capability | Practical effect |
|---|---|
| Guided engagement | Fewer missed steps across collect → probe → score → report |
| Multi-customer console | Switch engagements without juggling workspace folders |
| Remediation tracking | Turn scored findings into owned backlog items |
| Drift & monitoring | Compare runs and catch regressions between assessments |
| Stakeholder packs | Executive and technician output from one scored run |
| Vendor / PKI packs | Structured follow-ups for vendor questionnaires and trust anchors |
| Local appliance path | Optional Docker packaging for shared team use |
| Same evidence chain | UI-driven runs still produce CBOM and custody zips |

Until the UI ships, use the CLI above. Start with [Install](#install) and [Quick start](#quick-start).

---

## Documentation

| Doc | Contents |
|---|---|
| [`docs/usage.md`](docs/usage.md) | Full engagement guide |
| [`docs/discovery-matrix.md`](docs/discovery-matrix.md) | Surfaces → collectors |
| [`docs/plugin-contract.md`](docs/plugin-contract.md) | Extension API |
| [`docs/security-model.md`](docs/security-model.md) | Operator threat model & controls |
| [`docs/tool-inventory.md`](docs/tool-inventory.md) | Optional external tools & licenses |
| [`lab/README.md`](lab/README.md) | Local lab / compose fixtures |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Dev setup, DCO, PR expectations |
| [`SECURITY.md`](SECURITY.md) | Vulnerability reporting |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

---

## Security

- Report vulnerabilities via [SECURITY.md](SECURITY.md)
- Operator threat model and built-in controls (authorization gate, customer scoping, secret redaction, agent pack verification): [`docs/security-model.md`](docs/security-model.md)

---

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) (commits need a DCO `Signed-off-by` line) and the [Code of Conduct](CODE_OF_CONDUCT.md).

---

## License

**Apache License 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

Optional external tools (**acdi**, **sslyze**, **testssl.sh**, **OpenSSL**) are not bundled and keep their own licenses. `pqdisco doctor --fix` can still install them with the matching OS/arch path. See [`docs/tool-inventory.md`](docs/tool-inventory.md).
