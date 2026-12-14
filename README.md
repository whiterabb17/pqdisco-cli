<p align="center">
  <img src="docs/brand/pqdisco-logo-active.jpg" alt="PQDisco" width="220" />
</p>

<h1 align="center">pqdisco</h1>

<p align="center">
  <strong>Post-quantum cryptography discovery · CBOM · CNSA 2.0 readiness</strong><br />
  Authorized assessments only — inventory what you actually run, score it, ship evidence
</p>

<p align="center">
  <a href="#what-you-get">What you get</a> ·
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#workspace">Workspace</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#what-gets-scored">Scoring</a> ·
  <a href="#plugins">Plugins</a> ·
  <a href="#enterprise-edition">Enterprise</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#security">Security</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="#license">License</a>
</p>

---

`pqdisco` inventories the cryptography an organisation actually runs — TLS and SSH endpoints, certificate stores and PKI, VPN and firewall appliances, Windows Server / IIS, Wi-Fi / 802.1X, backup products, cloud posture, and network gear — then scores every finding against **NSA CNSA 2.0** / **NIST PQC** guidance.

> Use pqdisco only on systems you are authorized to assess. Profile-driven probes and remote collection refuse to run until the customer profile records written authorization.

---

## What you get

| Artifact | Description |
|---|---|
| **CBOM** | CycloneDX-style `cbom.json` plus technical Markdown / HTML inventory |
| **Executive report** | Green / Amber / Red cryptographic & quantum-readiness posture |
| **Technician pack** | Per-device backlog, playbooks, config snippets |
| **`readiness.json`** | Machine-readable scores for dashboards |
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

Optional external tools (**acdi**, **sslyze**, **testssl.sh**, **OpenSSL**) are **not** bundled with the wheel. `pqdisco doctor` detects what the current OS/arch is missing; `pqdisco doctor --fix` (or answering `y` at the prompt) runs the platform-correct install for each one — pip for sslyze, SHA-256-verified release binary for acdi, pinned git clone for testssl.sh, and winget / Homebrew / apt / dnf / … for OpenSSL. See [`docs/tool-inventory.md`](docs/tool-inventory.md).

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

# Or non-interactive (UI / scripts / CI):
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

---

## Workspace

Rules, collectors, agent scripts, and example profiles ship **inside the package**. Engagement data lives in a **workspace**, resolved in this order:

1. `$PQDISCO_HOME`, if set
2. Current directory, if it contains `profiles/` or `out/`
3. Per-user data directory (`%LOCALAPPDATA%\pqdisco`, `~/Library/Application Support/pqdisco`, or `$XDG_DATA_HOME/pqdisco`)

The workspace holds `profiles/`, `out/`, and optional `third_party/bin/` for external tools.

---

## Commands

| Command | What it does |
|---|---|
| `pqdisco init` | Create a workspace with example profiles and `out/` folders |
| `pqdisco create <id>` | Create `profiles/<id>.yaml` (interactive prompts, or flags / `--non-interactive` for UI/scripts) |
| `pqdisco doctor [--fix]` | Check host health; `--fix` auto-installs missing acdi / sslyze / testssl.sh / OpenSSL (OS-aware) |
| `pqdisco collect` | Local OS collectors, vendor fingerprinting, optional WinRM/SSH inventory |
| `pqdisco probe` | Active TLS / SSH probes for every profile-derived target (`--depth deep` → sslyze/paramiko) |
| `pqdisco azure` | Azure posture (Key Vault, App Service, Front Door, App Gateway, VPN, Storage, SQL, Entra apps) |
| `pqdisco score` | Merge raw JSONL; apply CNSA / unsupported-equipment / vendor-roadmap rules |
| `pqdisco report` | CBOM, Markdown/HTML inventory; with `--profile`, executive + technician reports |
| `pqdisco all` | collect → probe → (azure) → score → report |
| `pqdisco engage` | Doctor preflight → `all` → evidence & deliverable zips under `out/runs/<run_id>/` |
| `pqdisco agent bundle` / `ingest` | Offline agent zips for air-gapped hosts; checksum/HMAC-verified ingest |

Run `pqdisco <command> --help` for every flag.

Full engagement walkthrough: [`docs/usage.md`](docs/usage.md)  
Surface → collector map: [`docs/discovery-matrix.md`](docs/discovery-matrix.md)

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

Any installed distribution can add commands, report artifacts, sections, an HTML theme, PDF output, or doctor checks. The contract is versioned with pqdisco under SemVer — see [`docs/plugin-contract.md`](docs/plugin-contract.md).

Set `PQDISCO_DISABLE_PLUGINS=1` to run without plugins.

---

## Enterprise edition

**PQDisco Enterprise** is a separately licensed commercial edition with a local web UI, built on this CLI. It adds:

- POA&M tracker
- Drift & continuous monitoring
- Vendor-assurance and PKI roots-of-trust packs
- Branded PDF reports
- Browser-based engagement workflow

It runs as its own `pqdisco-enterprise` command, which **loads this CLI**. Plain `pqdisco` never loads Enterprise code and contains no licensing logic. The `poam` and `ui` commands listed by `pqdisco --help` are placeholders that print a short notice.

Everything in **this** repository stays free and open source under Apache-2.0.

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
- Operator threat model & built-in controls (authorization gate, customer scoping, secret redaction, agent pack verification): [`docs/security-model.md`](docs/security-model.md)

---

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) (commits need a DCO `Signed-off-by` line) and the [Code of Conduct](CODE_OF_CONDUCT.md).

---

## License

**Apache License 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

Optional external tools (**acdi**, **sslyze**, **testssl.sh**, **OpenSSL**) are not bundled and keep their own licenses. They are still **auto-installed** by `pqdisco doctor --fix`, which checks the host OS/arch and runs the matching install path for each tool — see [`docs/tool-inventory.md`](docs/tool-inventory.md).
