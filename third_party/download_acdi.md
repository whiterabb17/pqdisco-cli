# Installing acdi

The easy way is `pqdisco doctor --fix`. It downloads the release pinned in pqdisco and installs it
only if the SHA-256 matches.

To install it by hand:

1. Open https://github.com/vral-parmar/acdi/releases and download the binary for your OS and
   architecture.
2. Verify it against the release's `SHA256SUMS.txt`.
3. Place it in your workspace (`pqdisco doctor` shows the path under the `workspace` check):
   - Windows: `<workspace>/third_party/bin/acdi.exe`
   - Linux / macOS: `<workspace>/third_party/bin/acdi`, then `chmod +x`
4. Or set `ACDI_PATH` or `tools.acdi_path` in the customer profile.

`pqdisco collect` runs acdi on each entry in the profile's `scan_paths` (nothing is scanned while
that list is empty). acdi is MIT-licensed and is not bundled with pqdisco.
