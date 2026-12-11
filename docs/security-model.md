# Security model

pqdisco is run by an assessor against systems they are authorized to assess. It collects
cryptographic configuration, not data, but its output describes a customer's attack surface and
must be handled as confidential. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Trust boundaries

| Party | Trusted for |
|-------|-------------|
| Operator machine | Fully trusted. pqdisco does not defend against an attacker who controls it. |
| Customer profile | Trusted input written by the operator. |
| Scanned hosts and appliances | Untrusted. Banners, certificates and API responses are treated as data. |
| Agent evidence packs | Untrusted until checksum and HMAC verification pass. |
| Workspace | Trusted. The current directory becomes the workspace when it contains `profiles/` or `out/`, `collect` runs acdi from its `third_party/bin/`, and deep probes run `third_party/testssl.sh/testssl.sh`. Run pqdisco only in folders you created, or set `PQDISCO_HOME`. |
| Other files in the current directory | Not executed by name: on Windows pqdisco turns off current-directory executable lookup, so tools such as `openssl` resolve from `PATH` only. `doctor` checks that acdi exists but never runs it. |

## Controls

**Authorization gate.** With a profile, `probe`, `all` and `engage` refuse to start unless
`authorization.confirmed: true` is set. `collect` requires it whenever the profile has an
`authorization` block or any device uses `remote_winrm` / `remote_ssh`; local-only collection
from a legacy profile without that block is allowed. A one-off `probe --host` / `--ssh-host`
without `--profile` targets only the host you type and is not gated. Authenticated appliance
APIs, SNMPv3 and IKE probing each need an explicit `authorization.checklist` switch **and** a
per-device opt-in.

**Customer scoping.** Raw files are named with the customer id, and `score --customer` merges only
that customer's files, so one workspace can hold several engagements without mixing evidence.

**Secrets.** Profiles hold the names of environment variables, never credentials. Appliance
credentials are sent only over TLS pinned with `api_cert_sha256` or `api_ca_bundle` (or an
explicit `api_insecure_tls` opt-in), and session tokens are revoked after use. Before findings are
written, keys such as `password`, `psk`, `token`, `api_key`, `private_key` and
`connection_string` are replaced with `[REDACTED]`, as are Wi-Fi key material and bearer tokens
inside text.

**Agent pack verification.** `agent ingest` rejects packs whose members do not match
`SHA256SUMS`, rejects path traversal in member names, and checks the `SHA256SUMS.sig` HMAC with
`AGENT_HMAC_KEY` when `agent.require_hmac` is on. `--no-checksum` and `--allow-unsigned-agents`
exist for lab use only.

**Report output.** HTML reports escape every value from findings and profiles. CSV cells that
start with `=`, `+`, `-`, `@`, a tab or a carriage return are prefixed with `'` so spreadsheets do not run them as formulas.

**Third-party tools.** `doctor --fix` installs Python packages with pip (from your configured
index, unpinned) and OpenSSL with the system package manager. Everything it downloads directly is
pinned: acdi and the Windows GTK runtime installer are used only if their SHA-256 matches the value
built into pqdisco, and testssl.sh is cloned at a fixed tag and removed unless it is at the pinned
commit. acdi runs from the path you configured, `third_party/bin/`, or PATH, and testssl.sh from
`tools.testssl_path`, `third_party/testssl.sh/`, `third_party/bin/` or PATH, where `third_party/`
is checked in the workspace and then in the per-user data folder. Keep all of those locations
writable only by you.

**Plugins.** Installed plugins run with the operator's privileges, like any Python package. Install
only plugins you trust, or set `PQDISCO_DISABLE_PLUGINS=1`.

## Operator responsibilities

- Obtain written authorization and record it in `authorization.ticket` before setting `confirmed`.
- Store `out/`, `evidence.zip` and `deliverable.zip` encrypted, and send them only over channels
  agreed with the customer.
- Keep `AGENT_HMAC_KEY` and appliance credentials in a secret manager, not in shell history.
- Use read-only accounts for appliance APIs, SNMPv3 and remote collection.
