"""Entry-point plugin registry for optional pqdisco extensions.

Plugins are ordinary installed distributions that declare entry points in these groups:

=============================  ==========================================================
``pqdisco.cli_commands``       callable ``register(subparsers)`` adding argparse commands
``pqdisco.report_exporters``   ``ReportExporter`` (or list / zero-arg factory returning them)
``pqdisco.report_sections``    ``ReportSection`` (or list / factory)
``pqdisco.report_themes``      ``ReportTheme`` (or list / factory)
``pqdisco.pdf_renderers``      ``PdfRenderer`` (or factory)
``pqdisco.doctor_checks``      callable ``check(report)`` appending ``DoctorReport`` results
``pqdisco.storage``            ``Storage`` / ``StoragePlugin`` (first wins; default PlainStore)
=============================  ==========================================================

Applications that embed pqdisco (a launcher that wraps ``pqdisco.cli.main``) can instead add
objects to the same groups in code with :func:`register`.

The contract (these dataclasses and their call signatures) is versioned with pqdisco under
SemVer; see ``docs/plugin-contract.md``. A plugin that fails to load is reported on stderr and
skipped so the core CLI keeps working. ``PQDISCO_DISABLE_PLUGINS=1`` ignores entry-point plugins;
objects added with :func:`register` are always used.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from functools import lru_cache
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any, Callable

GROUP_CLI = "pqdisco.cli_commands"
GROUP_EXPORTERS = "pqdisco.report_exporters"
GROUP_SECTIONS = "pqdisco.report_sections"
GROUP_THEMES = "pqdisco.report_themes"
GROUP_PDF = "pqdisco.pdf_renderers"
GROUP_DOCTOR = "pqdisco.doctor_checks"
GROUP_STORAGE = "pqdisco.storage"
GROUPS = (
    GROUP_CLI,
    GROUP_EXPORTERS,
    GROUP_SECTIONS,
    GROUP_THEMES,
    GROUP_PDF,
    GROUP_DOCTOR,
    GROUP_STORAGE,
)

DISABLE_ENV = "PQDISCO_DISABLE_PLUGINS"

# Reserved for the PQDisco Enterprise UI (in development); core stubs them when absent.
ENTERPRISE_COMMANDS = {
    "poam": "POA&M tracker (Enterprise UI - in development)",
    "ui": "Launch the local Enterprise orchestrator UI (in development)",
}

def enterprise_hint(feature: str) -> str:
    return (
        f"{feature} will be provided by the PQDisco Enterprise UI (currently in development). "
        "See 'Enterprise UI (in development)' in the pqdisco README. "
        "The open-source CLI remains fully usable without it."
    )


_registered: dict[str, list[tuple[str, Any]]] = {}


def register(group: str, name: str, obj: Any) -> None:
    """Add ``obj`` to plugin ``group`` as if an installed entry point named ``name`` had loaded it.

    ``obj`` follows the same rules as the entry point object for that group (an instance, a list or
    a zero-argument factory). Registered objects load before entry-point plugins, in call order,
    so the embedding application wins where only the first object is used (PDF renderer, default theme).
    """
    if group not in GROUPS:
        raise ValueError(f"unknown plugin group {group!r}")
    _registered.setdefault(group, []).append((name, obj))
    reset_cache()


def clear_registered() -> None:
    """Drop everything added with :func:`register`."""
    _registered.clear()
    reset_cache()


def _describe(obj: Any) -> str:
    target = obj if callable(obj) else type(obj)
    return f"{getattr(target, '__module__', '?')}:{getattr(target, '__qualname__', type(obj).__name__)}"


def _sources(group: str) -> list[tuple[str, Callable[[], Any]]]:
    found: list[tuple[str, Callable[[], Any]]] = [(name, (lambda o=obj: o)) for name, obj in _registered.get(group, ())]
    if not _disabled():
        found += [(ep.name, ep.load) for ep in sorted(entry_points(group=group), key=lambda e: e.name)]
    return found


@dataclass(frozen=True)
class ReportExporter:
    """Writes extra artifacts during ``pqdisco report --profile``.

    ``export(findings, profile, out_dir, *, run_id, readiness) -> list[Path]``. Exporters run in
    ascending ``order``; they may stash metadata on ``profile`` (keys starting with ``_``) for
    report sections and may add keys to ``readiness`` (written to ``readiness.json``).
    """

    name: str
    order: int
    export: Callable[..., list[Path]]


@dataclass(frozen=True)
class ReportSection:
    """A section of the executive and/or technician customer reports.

    ``markdown(profile, detail) -> str`` and ``html(profile, escape, detail) -> str``; ``detail`` is
    False in the executive report. Return ``""`` to omit the section. The HTML must open with an
    element whose ``id`` equals ``id`` so the table of contents links resolve.
    """

    id: str
    label: str
    order: int
    markdown: Callable[[dict[str, Any], bool], str]
    html: Callable[[dict[str, Any], Callable[[Any], str], bool], str]
    executive: bool = True
    technician: bool = True


@dataclass(frozen=True)
class ReportTheme:
    """HTML shell for customer and inventory reports.

    ``render(*, report_title, report_type_tag, body_html, profile, toc_items) -> str`` where
    ``toc_items`` is a list of ``pqdisco.report_shell.TocItem``.
    """

    name: str
    render: Callable[..., str]


@dataclass(frozen=True)
class PdfRenderer:
    """``export_final_pdfs(out_dir, *, customer_name, rag, executive_html, technician_html,
    inventory_html) -> list[Path]`` and ``retry(out_dir) -> list[Path]``."""

    name: str
    export_final_pdfs: Callable[..., list[Path]]
    retry: Callable[[Path], list[Path]]


def _disabled() -> bool:
    return os.environ.get(DISABLE_ENV, "").strip().lower() in {"1", "true", "yes"}


def _flatten(obj: Any, kind: type | None) -> list[Any]:
    if kind is not None and callable(obj) and not isinstance(obj, kind) and not isinstance(obj, type):
        obj = obj()
    if isinstance(obj, (list, tuple)):
        return list(obj)
    return [obj]


@lru_cache(maxsize=None)
def _load(group: str, kind: type | None) -> tuple[Any, ...]:
    loaded: list[Any] = []
    for name, load in _sources(group):
        try:
            for item in _flatten(load(), kind):
                if kind is not None and not isinstance(item, kind):
                    raise TypeError(f"expected {kind.__name__}, got {type(item).__name__}")
                loaded.append(item)
        except Exception as exc:  # noqa: BLE001 — a broken plugin must not break the core CLI
            print(f"pqdisco: skipping plugin {group}:{name} ({exc})", file=sys.stderr)
    return tuple(loaded)


def reset_cache() -> None:
    _load.cache_clear()


def cli_commands() -> list[Callable[[Any], None]]:
    return list(_load(GROUP_CLI, None))


def report_exporters() -> list[ReportExporter]:
    return sorted(_load(GROUP_EXPORTERS, ReportExporter), key=lambda e: (e.order, e.name))


def report_sections() -> list[ReportSection]:
    return sorted(_load(GROUP_SECTIONS, ReportSection), key=lambda s: (s.order, s.id))


def report_themes() -> list[ReportTheme]:
    return list(_load(GROUP_THEMES, ReportTheme))


def pdf_renderer() -> PdfRenderer | None:
    found = _load(GROUP_PDF, PdfRenderer)
    return found[0] if found else None


def doctor_checks() -> list[Callable[[Any], None]]:
    return list(_load(GROUP_DOCTOR, None))


def storage_plugins() -> list[Any]:
    """Raw objects from ``pqdisco.storage`` (first usable store wins in ``pqdisco.storage.get``)."""
    return list(_load(GROUP_STORAGE, None))


def installed() -> dict[str, list[str]]:
    """``name=module:object`` per group for entry-point and registered plugins, for ``pqdisco doctor``."""
    out: dict[str, list[str]] = {}
    for group in GROUPS:
        names = [f"{name}={_describe(obj)}" for name, obj in _registered.get(group, ())]
        if not _disabled():
            names += sorted(f"{ep.name}={ep.value}" for ep in entry_points(group=group))
        if names:
            out[group] = names
    return out
