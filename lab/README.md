# PQDisco protocol probe lab

Docker fixtures for repeatable **TLS / SSH / SNMPv3 / IKE** probing without customer gear.
Run probes from the **host** (default) or from an optional **client container** on the same compose network.

Hardware appliances, agents, Azure/HSM, and the Enterprise UI stay in the sibling
[EncryptionTools](https://github.com/whiterabb17/EncryptionTools) live matrix
(`docs/LIVE_TESTING.md`). Do not duplicate those rows here.

## Matrix

| Service | Host bind | Exercises |
| --- | --- | --- |
| `tls-legacy` | `127.0.0.1:8443` | TLS 1.2 / classical suites → `pqdisco probe` |
| `tls-modern` | `127.0.0.1:8444` | TLS 1.3 modern suites → `pqdisco probe` |
| `ssh-legacy` | `127.0.0.1:2222` | OpenSSH 8.x classical KEX |
| `ssh-modern` | `127.0.0.1:2223` | Newer OpenSSH (PQ hybrid KEX when packaged) |
| `snmpv3` | `127.0.0.1:1161/udp` | SNMPv3 authPriv sysDescr (`pqdisco[snmp]`) |
| `ike-lab` | `127.0.0.1:500` (+4500) | `ike-scan` when installed + checklist |

## Prerequisites

- Docker Engine with Compose v2
- Host runner: editable install from repo root  
  `pip install -e ".[dev,remote,snmp]"`  
  Optional: `sslyze`, `ike-scan` on PATH for deep TLS / IKE
- OpenSSL **or** Docker (lab init can use `alpine/openssl` when `openssl` is missing)

## Quick start (host runner)

```powershell
# Windows
.\lab\scripts\lab.ps1 init
.\lab\scripts\lab.ps1 up
.\lab\scripts\lab.ps1 smoke
```

```bash
# Unix
chmod +x lab/scripts/lab.sh
./lab/scripts/lab.sh init
./lab/scripts/lab.sh up
./lab/scripts/lab.sh smoke
```

`smoke` brings fixtures up, runs `collect` (SNMP fingerprint) + `probe` + `score`, then asserts
tokens listed in `expected/smoke-tokens.txt`.

Individual steps: `doctor`, `probe`, `down`.

Profiles:

- Host: [`profiles/lab-protocol.yaml`](profiles/lab-protocol.yaml) (`127.0.0.1` + published ports)
- Compose client: [`profiles/lab-protocol.compose.yaml`](profiles/lab-protocol.compose.yaml)

SNMPv3 secrets default from [`.env.example`](.env.example); copy to `lab/.env` (gitignored) or export
`LAB_SNMP_AUTH` / `LAB_SNMP_PRIV`.

## Client container mode

When the host lacks Linux tooling (or you want network DNS names):

```bash
./lab/scripts/lab.sh client-probe
# or
./lab/scripts/lab.ps1 client-probe
```

This builds `pqdisco-client` (`lab/fixtures/client/Dockerfile`), starts fixtures with
`--profile client`, and runs collect/probe inside the compose network.

## Layout

```
lab/
  compose.yaml
  profiles/
  scripts/lab.ps1 | lab.sh
  fixtures/          # nginx, sshd, snmpd, strongswan, client
  expected/          # smoke assertion tokens
```

Set `PQDISCO_HOME` to `lab/` (the helpers do this) so `out/` lands under `lab/out/` (gitignored).

## Out of scope

FortiOS / SFOS / UniFi adapters, WinRM bastion, Windows/Linux agent packs, firmware / CI / HSM,
Azure / Entra / MHSM, and the Enterprise Docker appliance — tracked in EncryptionTools
`docs/LIVE_TESTING.md` and HC-* closeout tickets.
