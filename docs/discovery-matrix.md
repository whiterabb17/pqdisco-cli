# Discovery matrix: surfaces and collectors

Maps NSA CNSA 2.0 inventory needs and enterprise crypto surfaces to pqdisco collectors and rules.

## CNSA inventory focus

| Focus | What to find | Collector / command |
|-------|--------------|---------------------|
| Inventory: TLS | TLS versions, cipher suites and groups, certificate chains | `pqdisco probe`; IIS; nginx/apache/haproxy; acdi |
| Inventory: IPsec / VPN | Vendor VPN capability and version gates | Vendor fingerprinting; Windows RRAS / VPN profiles |
| Inventory: SSH | Host keys, key-exchange algorithms | Windows / Unix SSH collectors; `probe --ssh-host` |
| Inventory: PKI / certificates | Stores, key size, curves, signatures | Windows certificate stores; AD CS / certutil; Unix PEM files |
| Flagged algorithms | DSA, EdDSA, weak ECC, deprecated DH | `pqdisco score` with `rules/cnsa_algorithms.yaml` |
| TLS 1.3 and hybrid PQ | Legacy TLS; hybrid post-quantum groups | Probes, Schannel and Azure; technician config-snippet exports |
| Roots and reissue | CA and leaf crypto | AD CS and certificate stores |
| Product enablement | Installed versions against vendor gates | `rules/vendor_roadmaps.yaml` and installed products |
| Residual weak crypto | Live negotiation after changes | Re-run `pqdisco probe` |

## Enterprise surfaces

| Surface | Windows | Unix / network |
|---------|---------|----------------|
| TLS certificates | Certificate stores (thumbprint, validity, SAN); IIS binding to certificate map | PEM crawl; `openssl x509` SAN and dates; live `probe` |
| Schannel / TLS stack | Protocol and cipher-suite registry | nginx/apache/haproxy `ssl_protocols` / `ssl_ciphers` |
| Firewalls | Installed Sophos, Cisco and similar; Windows Firewall profiles | Vendor SSH / TLS targets from the profile |
| VPNs | RRAS and rasman; `Get-VpnConnection` profiles | strongSwan `ipsec` / `swanctl`; WireGuard |
| Windows Server / IIS | OS caption and build; HTTPS bindings with certificate attributes | n/a |
| AD CS / PKI | CertSvc; `certutil` templates and provider hints; CA chain attributes | FreeIPA / certmonger package hints |
| SSH | Host and user keys; `sshd_config`; OpenSSH.Server capability | `sshd -T` key exchange, ciphers, MACs and host keys; OpenSSL providers |
| Wi-Fi / 802.1X | `netsh wlan` authentication and cipher; NPS EAP hints | wpa_supplicant / hostapd configs; FreeRADIUS package |
| Disk encryption | BitLocker volumes; TPM presence | n/a |
| Backup systems | Backup products with version (Veeam, Acronis, ...) | Matching packages when present |
| OpenSSL libraries | n/a | libssl / openssl package versions |
| Network equipment | Profile `vendors:` and SSH banners | Same, plus unsupported-version rules |
| Cloud | n/a | `pqdisco azure`: Key Vault, App Service, Front Door, App Gateway, VPN, Storage, SQL, Entra apps |

## Unsupported or incapable equipment

| Rule source | Effect |
|-------------|--------|
| `rules/unsupported_equipment.yaml` | Marks end-of-life or PQC-incapable OS, appliances and apps, with an upgrade path in the report |
| Examples | Sophos XG/SG; old ASA / IOS-XE; Windows Server 2012 / 2016; OpenSSL 1.0 / 1.1; weak EAP / WEP / TKIP |

## Profile to evidence to reports

| Step | Input | Output |
|------|-------|--------|
| Inventory | `profiles/<customer>.yaml` `devices[]` | Expanded TLS targets, SSH targets and vendors |
| Collect / probe | Host, network and vendor collectors | `out/raw/*.jsonl` tagged with criticality and role |
| Score | `rules/*.yaml` | Posture and unsupported flags |
| Report | `pqdisco report --profile ...` | Executive (green / amber / red) and technician reports, CBOM |

Run as Administrator on Windows to read LocalMachine stores, IIS and AD CS.
