# Changelog

All notable changes to pqdisco are documented here. The project follows
[Semantic Versioning](https://semver.org/); the plugin contract in `docs/plugin-contract.md` is
part of the versioned API.

## Unreleased

### Changed

- Offline host **agents** (`pqdisco agent bundle|ingest`, packaged agent scripts, agent-host
  collect gates) moved to **PQDisco Enterprise**. Open-core keeps non-branded Markdown/HTML
  reports, CBOM, readiness, and engagement evidence/deliverable zips.
- Minimum Python lowered from 3.14 to **3.12** (`requires-python = ">=3.12"`). `doctor`,
  interpreter discovery, and the install scripts accept 3.12, 3.13, and 3.14; CI tests all three.

## 0.1.0 — first public release

First open-source release under Apache-2.0 on PyPI (`pip install pqdisco`). Stays on **0.x** until
the PQDisco Enterprise UI is complete; that milestone is **1.0.0**.

### Added

- Entry-point plugin registry (`pqdisco.plugins`): `cli_commands`, `report_exporters`,
  `report_sections`, `report_themes`, `pdf_renderers`, `doctor_checks`, and `storage` groups;
  `PQDISCO_DISABLE_PLUGINS=1` turns entry-point plugins off.
- Default `PlainStore` via `pqdisco.storage` (an embedding UI may register envelope encryption).
- Dependency-free **basic HTML theme** for inventory, executive and technician reports.
- Workspace resolution: `PQDISCO_HOME`, then the current directory (when it holds `profiles/`
  or `out/`), then the per-user data directory. `pqdisco init` creates the workspace in place.
- Rules, collectors and example profiles ship as package data, so `pip install pqdisco` works
  without a source checkout.
- `pqdisco create` for interactive and scripted customer profiles.
- `pqdisco.textutil` (`csv_cell`, `norm_vendor_key`) for exporters and plugins.
- `pqdisco --version`.
- `pqdisco.plugins.register()` and `cli.main(prog=..., version=...)` so another command can
  embed pqdisco and add plugins in code (see "Embedding pqdisco" in `docs/plugin-contract.md`).
- Deeper FortiOS / SFOS / UniFi appliance reads (`appliance_depth` / `local_session` on devices).
- Docker **protocol probe lab** under `lab/` (TLS/SSH/SNMPv3/IKE fixtures; host or client runner).
- One hardened config export per actionable finding and a truthful technical appendix.

### Notes

- **PQDisco Enterprise** is the complete paid UI for this CLI (extended features and components
  under a commercial license); offline agents, firmware / CI / HSM discovery, and browser
  orchestration are not part of this open-source package.
- PDF output, the branded report theme, POA&M tracking, drift reports, vendor-assurance and PKI
  packs, and the `poam` / `ui` commands are reserved for plugins / PQDisco Enterprise. Without
  them, `pqdisco report` writes Markdown, HTML, CBOM and `readiness.json`.
- `pqdisco.paths.tools_root()` is deprecated (warns) and returns `workspace_root()`; prefer
  `workspace_root()` / `resources_root()` / `rules_dir()` / `collectors_dir()` /
  `examples_dir()`. It will be removed in **1.0**.
