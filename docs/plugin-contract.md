# Plugin contract

pqdisco can be extended by any installed Python distribution that declares
[entry points](https://packaging.python.org/en/latest/specifications/entry-points/) in the groups
below. The dataclasses, call signatures and group names on this page are a **public API**,
versioned with pqdisco under [SemVer](https://semver.org/):

- a **minor** release may add groups, optional dataclass fields (with defaults) or optional
  keyword arguments;
- removing or renaming anything here, or changing a required signature, needs a **major** release.

Pin plugins to a compatible range, for example `pqdisco>=0.1,<1` while the project is on 0.x.

## Groups

| Entry-point group | Object the entry point loads | Used by |
|-------------------|------------------------------|---------|
| `pqdisco.cli_commands` | `register(subparsers)` callable | `pqdisco --help`, new subcommands |
| `pqdisco.report_exporters` | `ReportExporter` | `pqdisco report --profile` |
| `pqdisco.report_sections` | `ReportSection` | executive and technician reports |
| `pqdisco.report_themes` | `ReportTheme` | HTML shell of every report |
| `pqdisco.pdf_renderers` | `PdfRenderer` | PDF output and `report --retry-pdf` |
| `pqdisco.doctor_checks` | `check(report)` callable | `pqdisco doctor` |
| `pqdisco.storage` | `Storage` instance, `StoragePlugin`, or zero-arg factory | durable workspace IO (`pqdisco.storage.get`) |

For the four dataclass groups, an entry point may load an instance, a list or tuple of instances,
or a zero-argument factory returning either. A factory may return an empty list, for example
when a required runtime is missing. The dataclasses live in `pqdisco.plugins`.

```toml
# pyproject.toml of a plugin
[project.entry-points."pqdisco.report_sections"]
acme = "acme_pqdisco.plugin:report_sections"

[project.entry-points."pqdisco.cli_commands"]
acme = "acme_pqdisco.commands:register"
```

## Loading rules

- Entry points load in alphabetical order of entry-point name, once per process (cached).
- A plugin that raises while loading, or returns the wrong type, is skipped with a one-line
  `pqdisco: skipping plugin <group>:<name> (...)` message on stderr. The core CLI keeps working.
- `PQDISCO_DISABLE_PLUGINS=1` (or `true` / `yes`) ignores every entry-point plugin.
- `pqdisco doctor` lists every installed entry point and registered object (below) under the
  `plugins` check and then runs each `pqdisco.doctor_checks` callable.

## Embedding pqdisco in your own launcher

An application can ship its own command that loads pqdisco instead of being loaded by it. It adds
objects to the groups above in code, then hands over to the CLI:

```python
from pqdisco import cli, plugins

def main() -> None:
    plugins.register(plugins.GROUP_CLI, "acme", acme_commands.register)
    plugins.register(plugins.GROUP_SECTIONS, "acme", acme_plugin.report_sections)
    cli.main(prog="acme-pqdisco", version="1.4.0 (pqdisco 0.x)")
```

- `plugins.register(group, name, obj)` accepts the same objects as an entry point in that group
  and raises `ValueError` for an unknown group. `plugins.GROUPS` lists the valid groups.
- Registered objects load before entry-point plugins, in the order registered, so the embedding
  application wins where only the first object is used (the PDF renderer, and the default theme
  when `reporting.theme` is unset). They are used even when `PQDISCO_DISABLE_PLUGINS` is set and
  exist only in the process that registered them, so plain `pqdisco` never sees them.
- `cli.main(argv=None, *, prog="pqdisco", version=None)` sets the name shown in help and the
  string printed by `--version`.
- `plugins.clear_registered()` removes everything registered (useful in tests).

**PQDisco Enterprise** (complete paid UI for this CLI) uses this pattern: a local launcher
registers UI-backed exporters / commands, then runs the same CLI engine so open-source and
licensed UI-driven engagements stay on one discovery path.

## `cli_commands`

```python
def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser("acme", help="...")
    p.set_defaults(func=lambda args: 0)   # return the process exit code
```

The commands `poam` and `ui` are reserved for PQDisco Enterprise. When no plugin registers them,
the core adds a stub that prints a short paid-license notice and exits with code 2.

## `ReportExporter(name, order, export)`

```python
def export(findings: list[dict], profile: dict, out_dir: Path, *,
           run_id: str | None, readiness: dict) -> list[Path]: ...
```

Runs during `pqdisco report --profile`, after the built-in config-snippet export and before the
isolation export, in ascending `order` (then `name`). Return the files you wrote. You may:

- add keys to `readiness`, which is written to `readiness.json`;
- stash data for your report sections on `profile` under keys that start with `_`.

The core sets these keys on `profile` before exporters run:

| Key | Meaning |
|-----|---------|
| `_profile_path` | path of the profile YAML |
| `_no_persist` | `True` when `--no-persist` was given; keep stateful artifacts in memory only |
| `_findings_history_dir` | directory holding earlier findings snapshots for this customer |

## `ReportSection(id, label, order, markdown, html, executive=True, technician=True)`

```python
def markdown(profile: dict, detail: bool) -> str: ...
def html(profile: dict, escape: Callable[[Any], str], detail: bool) -> str: ...
```

`detail` is `False` in the executive report and `True` in the technician report. Return `""` to
omit the section. The HTML must start with an element whose `id` attribute equals the section
`id`, so the table-of-contents link resolves. Pass every value from findings or the profile
through `escape`. Sections are sorted by `order` together with the built-in sections
(config exports at 0, isolation at 30).

## `ReportTheme(name, render)`

```python
def render(*, report_title: str, report_type_tag: str, body_html: str,
           profile: dict, toc_items: list[pqdisco.report_shell.TocItem]) -> str: ...
```

Selection follows `reporting.theme` in the profile: `basic` forces the built-in shell, a theme
name picks that plugin theme, and an unset value uses the first installed plugin theme.
Without plugins the built-in basic shell is used.

## `PdfRenderer(name, export_final_pdfs, retry)`

```python
def export_final_pdfs(out_dir: Path, *, customer_name: str, rag: str, executive_html: str,
                      technician_html: str, inventory_html: str) -> list[Path]: ...
def retry(out_dir: Path) -> list[Path]: ...
```

Only the first installed renderer is used. The core produces no PDFs without one;
`report --retry-pdf` then exits with an error.

## `doctor_checks`

```python
from pqdisco.doctor import OK, WARN, FAIL

def check(report: pqdisco.doctor.DoctorReport) -> None:
    report.add("acme:runtime", OK, "details shown to the operator")
```

Use a name prefix unique to your plugin. A `FAIL` blocks `pqdisco engage` unless the operator
passes `--force`.

## Stable helpers

Plugins may also rely on `pqdisco.paths` (`resources_root`, `workspace_root`, `user_data_dir`,
`rules_dir`, `collectors_dir`, `agents_dir`, `examples_dir`, `third_party_dir`),
`pqdisco.report_shell.TocItem`, and these names in `pqdisco.doctor`:

| Name | Purpose |
|------|---------|
| `OK`, `WARN`, `FAIL`, `DoctorReport` | Status constants and the report passed to checks |
| `pip_target(extra)`, `pip_hint(extra)` | pip requirement / install hint for this install (editable checkout or PyPI) |
| `is_windows()`, `os_family()` | Platform detection (`windows`, `macos`, `linux`) |
| `pkg_version(dist)` | Installed distribution version, or `None` |
| `prepend_path(dir)` | Put a directory at the front of `PATH` for this process |
| `discover_gtk_bin()` | Locate a GTK runtime `bin` directory on Windows, or `None` |

Anything with a leading underscore is internal.
