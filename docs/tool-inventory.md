# Tool inventory

## Shipped with pqdisco (Apache-2.0)

Everything below is inside the `pqdisco` package (`pqdisco/_data/`) and is covered by the
project licence.

| Component | Package path |
|-----------|--------------|
| CLI, scoring, reports, CBOM export | `pqdisco/` |
| Windows host collector | `_data/collectors/windows/Collect-HostCrypto.ps1` |
| Unix host collector | `_data/collectors/unix/collect_host_crypto.py` |
| TLS / SSH probe | `_data/collectors/network/tls_ssh_probe.py` |
| Azure posture collector | `_data/collectors/cloud/azure/` |
| Vendor fingerprinting | `_data/collectors/vendor/` |
| Offline host agent | PQDisco Enterprise (`pqdisco_enterprise/_data/agents/`) |
| Rule files | `_data/rules/` |
| Example profiles | `_data/examples/` |

## Optional external tools (not bundled; doctor auto-installs)

pqdisco never ships these inside the package. `pqdisco doctor` always checks the host OS and
architecture for each tool; `pqdisco doctor --fix` (or answering `y` at the prompt) runs the
platform-correct install so they end up on the machine — pip, package manager, verified binary
download, or pinned git clone as listed below. When a tool is still missing after doctor, the
matching step is skipped or falls back to a built-in method. Each tool keeps its own licence on
the machine where it is installed.

| Tool | Licence | Used for | How pqdisco finds or installs it |
|------|---------|----------|----------------------------------|
| [acdi](https://github.com/vral-parmar/acdi) | MIT | CBOM discovery of the profile's `scan_paths` during `collect`; its CycloneDX output becomes findings in `acdi_<customer>.jsonl` | `tools.acdi_path`, `ACDI_PATH`, `third_party/bin/` (workspace, then per-user data folder), or PATH. `doctor --fix` downloads the pinned release and verifies its SHA-256 before installing it. |
| [sslyze](https://github.com/nabla-c0d3/sslyze) | AGPL-3.0 | Deep TLS enumeration (`probe --depth deep`) | Must be importable by the Python that runs pqdisco. `doctor --fix` runs `pip install sslyze`. |
| [testssl.sh](https://github.com/testssl/testssl.sh) | GPL-2.0 | Optional TLS enrichment | `tools.testssl_path`, `third_party/testssl.sh/` or `third_party/bin/` (workspace, then per-user data folder), or PATH. `doctor --fix` clones the pinned release tag and verifies its commit. |
| OpenSSL | Apache-2.0 (3.x) | Certificate parsing in collectors. **Required on Linux and macOS**: doctor fails without it, which stops `engage` unless you pass `--force`. Optional on Windows. | PATH. `doctor --fix` installs it with winget, Homebrew or the system package manager. |
| paramiko | LGPL-2.1 | SSH probes and remote inventory | `pip install "pqdisco[remote]"` |
| pywinrm | MIT | WinRM remote inventory | `pip install "pqdisco[remote]"` |
| pysnmp | BSD-2-Clause | SNMPv3 `sysDescr` checks | `pip install "pqdisco[snmp]"` |
| Azure SDKs | MIT | Azure posture collector | `pip install "pqdisco[azure]"`; `doctor --fix` installs it only when the profile sets `azure.enabled: true` |

pqdisco imports sslyze as a library only when you have installed it yourself. If you
redistribute an environment that contains sslyze or testssl.sh, check the AGPL-3.0 and GPL-2.0
terms first.

## Readiness

`pqdisco doctor` checks on Windows, Linux and macOS that every built-in collector parses or
compiles and that **acdi**, **sslyze**, **testssl.sh**, and **OpenSSL** are present (plus profile-
gated extras such as Azure SDKs). `pqdisco doctor --fix` installs whatever is missing using the
OS-matched path in the table above. Doctor only checks that acdi exists; it never runs it.
