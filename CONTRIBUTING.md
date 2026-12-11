# Contributing to pqdisco

Thanks for helping improve pqdisco. Bug reports, rule updates, new collectors and docs fixes are
all welcome.

## Developer Certificate of Origin (DCO)

pqdisco uses the [Developer Certificate of Origin 1.1](https://developercertificate.org/) instead
of a CLA. By adding a `Signed-off-by` line to a commit you certify that you wrote the change, or
otherwise have the right to submit it under the project's open-source license (Apache-2.0):

```
Signed-off-by: Jane Developer <jane@example.com>
```

`git commit -s` adds it for you. The name and email must match the commit author. Pull requests
with unsigned commits fail the DCO check; fix them with `git rebase --signoff main` and force-push.

## Development setup

```bash
git clone <your fork> pqdisco-cli && cd pqdisco-cli
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev,remote,snmp]"
pytest -q
```

Python 3.14+. Tests run with `PQDISCO_DISABLE_PLUGINS=1` set by `tests/conftest.py`, so installed
plugins never change their results.

## Layout

| Path | Contents |
|------|----------|
| `src/pqdisco/` | CLI, scoring, merge, reports, doctor, plugin registry |
| `src/pqdisco/_data/rules/` | CNSA, unsupported-equipment, vendor-roadmap and platform rules |
| `src/pqdisco/_data/collectors/` | Windows (PowerShell), Unix, network, Azure and vendor collectors |
| `src/pqdisco/_data/agents/` | Offline agent scripts bundled by `pqdisco agent bundle` |
| `src/pqdisco/_data/examples/` | Example customer profile and targets files |
| `tests/` | pytest suite (no network access; vendor APIs use recorded fixtures) |

## Guidelines

- Keep collectors **read-only** and safe on production systems. No secrets in findings: redact
  PSKs, private keys and tokens at the source, and add a test for it.
- Every finding follows the contract in `src/pqdisco/_data/collectors/common/finding_shape.md`.
- Rule changes need a test in `tests/test_score.py` or `tests/test_unsupported.py`, and a source
  (NSA / NIST / vendor advisory) in the PR description.
- Core must not import plugin code or report-only libraries (Jinja2, WeasyPrint, web frameworks);
  `tests/test_import_boundary.py` enforces this. New extension points go through
  `pqdisco/plugins.py` and `docs/plugin-contract.md`.
- Run `pytest -q` before opening a PR. CI runs the suite on Ubuntu and Windows and smoke-tests the
  built wheel.

## Reporting security issues

Please do **not** open public issues for vulnerabilities — see [SECURITY.md](SECURITY.md).
