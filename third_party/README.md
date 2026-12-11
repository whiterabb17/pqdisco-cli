# Third-party tools

Optional binaries live under `bin/` (gitignored). Use `download_acdi.md` for instructions.

| Tool | Role | Required? |
|------|------|-----------|
| [acdi](https://github.com/vral-parmar/acdi) | Filesystem / cert / TLS CBOM scanner | Optional (recommended) |
| [sslyze](https://github.com/nabla-c0d3/sslyze) | Deep TLS suite enumeration | Optional |
| [testssl.sh](https://github.com/testssl/testssl.sh) | Deep TLS script | Optional |

Set `tools.acdi_path` in your profile or `ACDI_PATH` env var after installing.
