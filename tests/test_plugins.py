"""Plugin registry, enterprise stubs, and the community-edition report path."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from pqdisco import plugins
from pqdisco.cli import build_parser
from pqdisco.cli import main as _main
from pqdisco.customer_reports import EXECUTIVE, TECHNICIAN, export_customer_reports, report_sections
from pqdisco.plugins import PdfRenderer, ReportExporter, ReportSection, ReportTheme
from pqdisco.report_shell import BASIC_THEME, TocItem, active_theme_name, render_report_shell


def main(argv: list[str]) -> int:
    with pytest.raises(SystemExit) as exc:
        _main(argv)
    return exc.value.code


@pytest.fixture
def fake_entry_points(monkeypatch):
    """Register in-memory entry points per group and re-enable plugin loading."""
    registry: dict[str, list] = {}

    def entry_points(group: str):
        return registry.get(group, [])

    def add(group: str, name: str, obj):
        def load():
            if isinstance(obj, Exception):
                raise obj
            return obj

        registry.setdefault(group, []).append(SimpleNamespace(name=name, value=f"test:{name}", load=load))

    monkeypatch.delenv(plugins.DISABLE_ENV, raising=False)
    monkeypatch.setattr(plugins, "entry_points", entry_points)
    plugins.reset_cache()
    yield add
    plugins.reset_cache()


def test_disabled_env_ignores_plugins(fake_entry_points, monkeypatch):
    fake_entry_points(plugins.GROUP_THEMES, "t", ReportTheme("x", lambda **_: ""))
    monkeypatch.setenv(plugins.DISABLE_ENV, "1")
    plugins.reset_cache()
    assert plugins.report_themes() == []
    assert plugins.installed() == {}


def test_broken_plugin_is_skipped(fake_entry_points, capsys):
    fake_entry_points(plugins.GROUP_SECTIONS, "bad", RuntimeError("boom"))
    fake_entry_points(plugins.GROUP_SECTIONS, "wrong", "not a section")
    good = ReportSection("g", "Good", 5, lambda p, d: "## Good", lambda p, e, d: "<h2 id='g'>Good</h2>")
    fake_entry_points(plugins.GROUP_SECTIONS, "good", lambda: [good])
    assert plugins.report_sections() == [good]
    err = capsys.readouterr().err
    assert "skipping plugin pqdisco.report_sections:bad" in err
    assert "skipping plugin pqdisco.report_sections:wrong" in err


def test_sections_merge_with_builtins_in_order(fake_entry_points):
    fake_entry_points(
        plugins.GROUP_SECTIONS,
        "p",
        [
            ReportSection("late", "Late", 99, lambda p, d: "", lambda p, e, d: ""),
            ReportSection("exec-only", "Exec", 15, lambda p, d: "", lambda p, e, d: "", technician=False),
        ],
    )
    assert [s.id for s in report_sections(TECHNICIAN)] == ["config-exports", "isolation", "late"]
    assert [s.id for s in report_sections(EXECUTIVE)] == ["exec-only", "late"]


def test_community_sections_are_builtin_only():
    assert [s.id for s in report_sections(TECHNICIAN)] == ["config-exports", "isolation"]
    assert report_sections(EXECUTIVE) == []


def test_basic_theme_is_default_and_escapes():
    html = render_report_shell(
        report_title="<Report>",
        report_type_tag="Tag",
        body_html="<h1 id='summary'>S</h1>",
        profile={"customer": {"name": "A&B"}},
        toc_items=[TocItem("summary", "Summary")],
    )
    assert active_theme_name() == BASIC_THEME
    assert "&lt;Report&gt;" in html and "A&amp;B" in html
    assert 'href="#summary"' in html and "<h1 id='summary'>S</h1>" in html


def test_theme_selection(fake_entry_points):
    fake_entry_points(plugins.GROUP_THEMES, "a", ReportTheme("fancy", lambda **kw: f"FANCY:{kw['report_title']}"))
    kw = dict(report_type_tag="t", body_html="", toc_items=[])
    assert render_report_shell(report_title="R", profile={}, **kw) == "FANCY:R"
    assert active_theme_name({"reporting": {"theme": "basic"}}) == BASIC_THEME
    assert "FANCY" not in render_report_shell(report_title="R", profile={"reporting": {"theme": "basic"}}, **kw)


@pytest.fixture
def registered():
    plugins.clear_registered()
    yield plugins.register
    plugins.clear_registered()


def test_registered_plugins_load_before_entry_points(fake_entry_points, registered):
    ep = ReportExporter("from-ep", 10, lambda *a, **k: [])
    reg = ReportExporter("from-code", 10, lambda *a, **k: [])
    fake_entry_points(plugins.GROUP_EXPORTERS, "ep", ep)
    registered(plugins.GROUP_EXPORTERS, "code", lambda: [reg])
    assert plugins.report_exporters() == [reg, ep]
    assert plugins.installed()[plugins.GROUP_EXPORTERS] == [
        f"code={__name__}:test_registered_plugins_load_before_entry_points.<locals>.<lambda>",
        "ep=test:ep",
    ]


def test_registered_pdf_renderer_wins_over_entry_point(fake_entry_points, registered):
    fake_entry_points(plugins.GROUP_PDF, "third-party", PdfRenderer("other", lambda d, **k: [], lambda d: []))
    registered(plugins.GROUP_PDF, "embedded", PdfRenderer("embedded", lambda d, **k: [], lambda d: []))
    assert plugins.pdf_renderer().name == "embedded"


def test_registered_plugins_ignore_disable_env(fake_entry_points, registered, monkeypatch):
    theme = ReportTheme("embedded", lambda **_: "")
    fake_entry_points(plugins.GROUP_THEMES, "ep", ReportTheme("ep", lambda **_: ""))
    registered(plugins.GROUP_THEMES, "code", theme)
    monkeypatch.setenv(plugins.DISABLE_ENV, "1")
    plugins.reset_cache()
    assert plugins.report_themes() == [theme]
    assert list(plugins.installed()) == [plugins.GROUP_THEMES]


def test_registered_cli_command_replaces_stub(registered):
    def register(sub):
        sub.add_parser("ui").set_defaults(func=lambda a: 7)

    registered(plugins.GROUP_CLI, "embedded", register)
    assert main(["ui"]) == 7


def test_register_rejects_unknown_group(registered):
    with pytest.raises(ValueError, match="unknown plugin group"):
        registered("pqdisco.nope", "x", object())


def test_main_accepts_launcher_prog_and_version(capsys):
    with pytest.raises(SystemExit) as exc:
        _main(["--version"], prog="acme-pqdisco", version="9.9 (pqdisco 2.0.0)")
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "acme-pqdisco 9.9 (pqdisco 2.0.0)"


def test_top_level_help_is_cp1252_safe():
    """Windows wheel-smoke runs --help on a cp1252 console; keep argparse text ASCII."""
    help_text = build_parser().format_help()
    help_text.encode("cp1252")


def test_enterprise_commands_are_stubbed(capsys):

    parser = build_parser()
    args = parser.parse_args(["poam", "list", "--profile", "x.yaml"])
    assert args.func(args) == 2
    err = capsys.readouterr().err
    assert "PQDisco Enterprise UI" in err
    assert "in development" in err.lower()
    assert main(["ui"]) == 2


def test_plugin_cli_command_registered(fake_entry_points):
    def register(sub):
        p = sub.add_parser("poam")
        p.set_defaults(func=lambda a: 42)

    fake_entry_points(plugins.GROUP_CLI, "x", register)
    assert main(["poam"]) == 42


def test_retry_pdf_without_renderer(tmp_path, capsys):
    assert main(["report", "--in", str(tmp_path), "--out", str(tmp_path), "--retry-pdf"]) == 1
    err = capsys.readouterr().err
    assert "PDF export" in err and "Enterprise UI" in err
    assert "in development" in err.lower()


def _profile() -> dict:
    return {
        "customer": {"id": "acme", "name": "Acme"},
        "devices": [{"name": "fw1", "ip": "192.0.2.1", "role": "firewall", "criticality": "high"}],
    }


def _finding() -> dict:
    return {
        "host": "192.0.2.1",
        "surface": "tls",
        "posture": "remove",
        "algorithms": ["RSA-2048"],
        "reason": "classical key exchange",
    }


def test_customer_reports_community_edition(tmp_path):
    written = export_customer_reports([_finding()], _profile(), tmp_path, run_id="r1", archive_prior=False)
    names = {p.name for p in written}
    assert {"executive_readiness.md", "technician_migration.md", "readiness.json"} <= names
    assert not any(n.endswith(".pdf") for n in names)
    assert not (tmp_path / "poam").exists()
    exec_md = (tmp_path / "executive_readiness.md").read_text(encoding="utf-8")
    assert "POA&M" not in exec_md and "LATICE" not in exec_md.split("## Scope note")[1]
    tech_html = (tmp_path / "technician_migration.html").read_text(encoding="utf-8")
    assert 'href="#config-exports"' in tech_html and 'href="#poam"' not in tech_html
    readiness = json.loads((tmp_path / "readiness.json").read_text(encoding="utf-8"))
    assert "pki" not in readiness and readiness["run_id"] == "r1"


def test_customer_reports_runs_plugin_exporters_and_pdf(fake_entry_points, tmp_path):
    calls: list[str] = []

    def export(findings, profile, out_dir, *, run_id, readiness):
        calls.append(run_id)
        readiness["extra"] = {"ok": True}
        profile["_extra"] = "seen"
        p = Path(out_dir) / "extra.txt"
        p.write_text("x", encoding="utf-8")
        return [p]

    def pdfs(out_dir, **kw):
        p = Path(out_dir) / "final_report.pdf"
        p.write_bytes(b"%PDF")
        assert kw["executive_html"].is_file() and kw["customer_name"] == "Acme"
        return [p]

    fake_entry_points(plugins.GROUP_EXPORTERS, "e", ReportExporter("extra", 10, export))
    fake_entry_points(
        plugins.GROUP_SECTIONS,
        "s",
        ReportSection(
            "extra",
            "Extra",
            10,
            lambda p, d: f"## Extra {p['_extra']} detail={d}",
            lambda p, e, d: f"<h2 id='extra'>Extra {e(p['_extra'])}</h2>",
        ),
    )
    fake_entry_points(plugins.GROUP_PDF, "p", PdfRenderer("fake", pdfs, lambda d: []))
    written = export_customer_reports([_finding()], _profile(), tmp_path, run_id="r2", archive_prior=False)
    names = {p.name for p in written}
    assert calls == ["r2"] and {"extra.txt", "final_report.pdf"} <= names
    assert "## Extra seen detail=False" in (tmp_path / "executive_readiness.md").read_text(encoding="utf-8")
    assert "## Extra seen detail=True" in (tmp_path / "technician_migration.md").read_text(encoding="utf-8")
    assert json.loads((tmp_path / "readiness.json").read_text(encoding="utf-8"))["extra"] == {"ok": True}
