# Changelog

All notable changes to pqdisco are documented here. The project follows
[Semantic Versioning](https://semver.org/); the plugin contract in `docs/plugin-contract.md` is
part of the versioned API.

## Unreleased

### Fixed

- Doctor collector syntax checks compile in-memory and run `--help` with `python -B` (no
  `__pycache__` writes), so `doctor` / Setup work in read-only Docker site-packages.

### Added

- HC-03: Windows `Collect-Agent.ps1` PS 5.1 CNG PKCS#8 ECDSA (openssl → PS7 → CNG), fail-closed
  when `signing_key.pem` present, HMAC `SHA256SUMS.sig` fallback; `SIGNING.md` +
  `scripts/agent_signing_smoke.ps1` / lab-smoke Windows job.
- `pqdisco.storage` group with default `PlainStore` (Enterprise may register envelope encryption).
- Agent evidence signing with ECDSA P-384 / SHA-384 (Linux openssl, Windows ECDsaCng); `agent.require_signature`.
- Deeper FortiOS / SFOS / UniFi appliance reads (`appliance_depth` / `local_session` on devices).
- Docker **protocol probe lab** under `lab/` (TLS/SSH/SNMPv3/IKE fixtures; host or client runner via
  `lab/scripts/lab.sh` / `lab.ps1`). Appliance/agent/cloud live matrix remains in Enterprise.

### Notes

- Firmware LMS/XMSS/CMS, CI/CD signing discovery, and HSM inventory are **Enterprise-only**
  (license features `firmware_signing`, `cicd_signing`, `hsm`) — not part of this package.
- Remaining hardening thin spots (agent packs, `live_verified` scoring, seal paths) are tracked as
  HC-* tickets in Enterprise `docs/TODO-hardening-closeout.md`.

## 2.0.0 — first public release

First open-source release under Apache-2.0.

### Added

- Entry-point plugin registry (`pqdisco.plugins`): `cli_commands`, `report_exporters`,
  `report_sections`, `report_themes`, `pdf_renderers` and `doctor_checks` groups;
  `PQDISCO_DISABLE_PLUGINS=1` turns them off.
- Dependency-free **basic HTML theme** for inventory, executive and technician reports.
- Workspace resolution: `PQDISCO_HOME`, then the current directory (when it holds `profiles/`
  or `out/`), then the per-user data directory. `pqdisco init` creates the workspace in place.
- Rules, collectors, agent scripts and example profiles ship as package data, so `pip install
  pqdisco` works without a source checkout.
- `pqdisco.textutil` (`csv_cell`, `norm_vendor_key`) for exporters and plugins.
- `pqdisco --version`.
- `pqdisco.plugins.register()` and `cli.main(prog=..., version=...)` so another command can
  embed pqdisco and add plugins in code (see "Embedding pqdisco" in `docs/plugin-contract.md`).

### Changed (breaking)

- `pqdisco.paths.tools_root()` is deprecated (warns) and returns `workspace_root()`; use
  `workspace_root()` for operator data and `resources_root()` / `rules_dir()` /
  `collectors_dir()` / `agents_dir()` / `examples_dir()` for packaged data. It will be removed in
  3.0.
- PDF output, the branded report theme, POA&M tracking, drift reports, vendor-assurance and PKI
  packs, and the `poam` / `ui` commands are no longer part of the core package. They are provided
  by plugins; without one, `pqdisco report` writes Markdown, HTML, CBOM and `readiness.json`, and
  `--retry-pdf`, `poam` and `ui` print a notice.
- `pqdisco report --no-poam-persist` is now `--no-persist` (the old flag still works).
- The `pdf`, `pdf_chromium` and `ui` extras were removed.
