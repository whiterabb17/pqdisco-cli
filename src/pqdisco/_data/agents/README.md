# Offline host agents

Run deep host crypto inventory **on customer machines** without installing pqdisco there.
Return the generated `evidence.zip` to the assessor for `pqdisco agent ingest`.

## Assessor workflow

1. Build an offline bundle on your workstation:

   ```bash
   pqdisco agent bundle --platform windows -o bundles/acme_windows.zip
   pqdisco agent bundle --platform linux -o bundles/acme_linux.zip
   # or both:
   pqdisco agent bundle --platform all -o bundles/acme
   ```

2. Transfer the bundle to the target host (USB, ticket attachment, etc.).

3. Agree a **customer id** and **run id** with the engagement (`customer.id` in the profile and
   `pqdisco all --run-id …`).

4. After the customer returns each `evidence.zip`:

   ```bash
   pqdisco agent ingest path/to/evidence.zip --profile profiles/acme.yaml
   ```

   Without `--profile`, ingest looks for `profiles/<customer.id>.yaml` in the workspace.

5. Run the normal pipeline with the **same run id**:

   ```bash
   pqdisco all --profile profiles/acme.yaml --run-id <RUN_ID>
   ```

## Windows (customer host)

Extract the bundle, then from an elevated PowerShell session if needed:

```powershell
.\agent\windows\Collect-Agent.ps1 `
  -CustomerId acme-corp `
  -RunId 20261207T120000Z-a1b2c3d4 `
  -OutputZip C:\Temp\evidence.zip `
  -CollectorsRoot .\collectors
```

Send `evidence.zip` back through your secure channel. Do not email findings unencrypted.

## Linux (customer host)

```bash
chmod +x agent/linux/collect_agent.sh
./agent/linux/collect_agent.sh \
  -c acme-corp \
  -r 20261207T120000Z-a1b2c3d4 \
  -o /tmp/evidence.zip \
  -C ./collectors
```

Requires `python3` for packaging; collectors use `bash` or `python3` as available.

## Evidence pack layout

Each zip matches the pqdisco evidence contract:

- `manifest.json` — `customer_id`, `run_id`, `host_id`, file metadata
- `raw/*.jsonl` — collector output
- `profile/*` — optional customer profile copy
- `SHA256SUMS` — SHA-256 of every member (ingest rejects tampered packs)

Optional HMAC signing: see [SIGNING.md](SIGNING.md).

## Profile

Mark hosts that must use the agent in the customer profile:

```yaml
devices:
  - name: dc01
    hostname: dc01.acme.example
    platform: windows
    collection: agent   # local | agent | remote_winrm | remote_ssh | skip
```

`collection: local` runs collectors on the assessor machine (default). `agent` requires an ingested
pack for that host and `run_id` before `pqdisco collect` / `pqdisco all` unless
`--allow-missing-agents` is set. When any device uses `collection: agent`, `agent.require_hmac`
defaults to `true`; see [SIGNING.md](SIGNING.md).