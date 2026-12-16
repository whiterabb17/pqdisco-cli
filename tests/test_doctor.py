from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
from pathlib import Path
from unittest.mock import patch

from pqdisco.doctor import (
    FAIL,
    OK,
    WARN,
    DoctorReport,
    _os_family,
    _severity_for_collector,
    apply_fixes,
    check_profile,
    describe_fixes,
    doctor_exit_code,
    format_report,
    plan_fixes,
    prompt_autofix,
    run_doctor,
)


def test_run_doctor_returns_checks():
    report = run_doctor(None)
    names = {c.name for c in report.checks}
    assert "python" in names
    assert "platform:support" in names
    assert "rules:files" in names
    assert "collectors:summary" in names
    assert "compat:windows-collectors" in names
    assert "compat:unix-collectors" in names
    assert "collector:windows.host" in names
    assert "collector:network.probe" in names
    assert "collector:azure.posture" in names
    assert "host:pkg-manager" in names
    assert "tool:acdi" in names
    assert "tool:sslyze" in names
    assert "tool:paramiko" in names
    assert "tool:testssl" in names
    assert "profile" in names
    text = format_report(report)
    assert "Host OS family:" in text
    assert "Collectors ready:" in text
    assert "External tools ready:" in text


def test_format_and_exit_code():
    report = DoctorReport()
    report.add("a", OK, "fine")
    report.add("b", WARN, "optional")
    text = format_report(report)
    assert "HEALTHY" in text
    assert doctor_exit_code(report) == 0
    report.add("c", FAIL, "broken")
    text = format_report(report)
    assert "UNHEALTHY" in text
    assert doctor_exit_code(report) == 1


def test_profile_check_example():
    report = DoctorReport()
    path = examples_dir() / "customer_profile.example.yaml"
    from pqdisco.doctor import _load_profile_dict

    profile = _load_profile_dict(path)
    check_profile(report, path, profile)
    assert report.checks
    assert all(c.status in {OK, WARN} for c in report.checks)
    profile_rows = [c for c in report.checks if c.name == "profile"]
    assert len(profile_rows) == 1
    assert "devices=" in profile_rows[0].detail


def test_plan_fixes_for_missing_packages_and_tools():
    report = DoctorReport()
    report.add("package:Jinja2", FAIL, "missing")
    report.add("package:weasyprint", FAIL, "missing")
    report.add("weasyprint:runtime", FAIL, "native")
    report.add("tool:azure-identity", WARN, "missing")
    report.add("tool:third_party_bin", WARN, "empty")
    report.add("host:openssl", WARN, "missing")
    report.add("tool:acdi", WARN, "missing")
    report.add("tool:sslyze", WARN, "missing")
    report.add("tool:testssl", WARN, "missing")
    actions = plan_fixes(report)
    assert "pip_pdf" in actions
    assert "pip_azure" not in actions  # only planned when the profile enables Azure (FAIL)
    azure_on = DoctorReport()
    azure_on.add("tool:azure-identity", FAIL, "missing")
    assert "pip_azure" in plan_fixes(azure_on)
    assert "pip_sslyze" in actions
    assert "dirs" in actions
    assert "gtk_native" in actions
    assert "openssl_host" in actions
    assert "fetch_acdi" in actions
    assert "fetch_testssl" in actions
    labels = describe_fixes(actions)
    assert any("Win/Linux/macOS" in x or "GTK/Pango" in x for x in labels)


def test_apply_dirs_fix(tmp_path, monkeypatch):
    monkeypatch.setenv("PQDISCO_HOME", str(tmp_path))
    results = apply_fixes(["dirs"])
    assert results[0].ok
    assert (tmp_path / "out" / "raw").is_dir()
    assert (tmp_path / "profiles").is_dir()
    assert (tmp_path / "third_party" / "bin").is_dir()


def test_prompt_autofix_yes_no():
    with patch("builtins.input", return_value="y"):
        assert prompt_autofix(["dirs"], stdin_tty=True) is True
    with patch("builtins.input", return_value="n"):
        assert prompt_autofix(["dirs"], stdin_tty=True) is False
    assert prompt_autofix(["dirs"], stdin_tty=False) is False


def test_profile_required_external_tools_escalate():
    with (
        patch("pqdisco.doctor._resolve_sslyze", return_value=None),
        patch("pqdisco.doctor._resolve_paramiko", return_value=None),
        patch("pqdisco.doctor._resolve_acdi", return_value=None),
        patch("pqdisco.doctor._resolve_testssl", return_value=None),
    ):
        report = run_doctor(examples_dir() / "customer_profile.example.yaml")
    by = report.by_name()
    assert by["tool:acdi"].status == WARN
    assert by["tool:sslyze"].status == WARN
    assert by["tool:paramiko"].status == WARN
    assert by["tool:testssl"].status == WARN


def test_collector_severity_is_os_aware():
    # Native failures are FAIL; foreign-OS failures are WARN
    with patch("pqdisco.doctor._os_family", return_value="windows"):
        assert _severity_for_collector("windows", ok=False) == FAIL
        assert _severity_for_collector("unix", ok=False) == WARN
        assert _severity_for_collector("any", ok=False) == FAIL
    with patch("pqdisco.doctor._os_family", return_value="linux"):
        assert _severity_for_collector("windows", ok=False) == WARN
        assert _severity_for_collector("unix", ok=False) == FAIL
        assert _severity_for_collector("any", ok=False) == FAIL
    with patch("pqdisco.doctor._os_family", return_value="macos"):
        assert _severity_for_collector("unix", ok=False) == FAIL
        assert _severity_for_collector("windows", ok=False) == WARN


def test_os_family_known():
    assert _os_family() in {"windows", "linux", "macos"}


def test_sslyze_on_path_from_other_python_still_offers_install():
    from pqdisco.doctor import DoctorReport, check_external_tools

    with (
        patch("pqdisco.doctor._try_import", side_effect=lambda m: (False, "no module")),
        patch("pqdisco.doctor.shutil.which", side_effect=lambda n: r"C:\Py310\Scripts\sslyze.exe" if n == "sslyze" else None),
    ):
        report = DoctorReport()
        check_external_tools(report, {})
    check = report.by_name()["tool:sslyze"]
    assert check.status == WARN and "another Python" in check.detail
    assert "pip_sslyze" in plan_fixes(report)


class _FakeResp:
    def __init__(self, data: bytes):
        self._data = data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self) -> bytes:
        return self._data


def _patch_acdi_download(tmp_path, payload: bytes, digest: str):
    from pqdisco import doctor

    return (
        patch.object(doctor, "third_party_dir", lambda: tmp_path),
        patch.object(doctor, "_os_family", lambda: "linux"),
        patch.object(doctor, "_is_windows", lambda: False),
        patch.object(doctor.platform, "machine", lambda: "x86_64"),
        patch.dict(doctor._ACDI_ASSETS, {("linux", "x86_64"): ("acdi-test", digest)}),
        patch.object(doctor.urllib.request, "urlopen", lambda *a, **k: _FakeResp(payload)),
    )


def test_fetch_acdi_installs_only_when_sha256_matches(tmp_path):
    import contextlib
    import hashlib

    from pqdisco import doctor

    payload = b"acdi-binary"
    with contextlib.ExitStack() as stack:
        for p in _patch_acdi_download(tmp_path, payload, "0" * 64):
            stack.enter_context(p)
        bad = doctor._fetch_acdi()
    assert not bad.ok and "sha256 mismatch" in bad.detail
    assert not (tmp_path / "bin" / "acdi").exists()

    with contextlib.ExitStack() as stack:
        for p in _patch_acdi_download(tmp_path, payload, hashlib.sha256(payload).hexdigest()):
            stack.enter_context(p)
        good = doctor._fetch_acdi()
    assert good.ok and "sha256 verified" in good.detail
    assert (tmp_path / "bin" / "acdi").read_bytes() == payload


def test_doctor_never_executes_workspace_acdi(tmp_path):
    from pqdisco.doctor import DoctorReport, check_external_tools

    fake = tmp_path / "acdi.exe"
    fake.write_bytes(b"x")
    with (
        patch("pqdisco.doctor._resolve_acdi", return_value=fake),
        patch("pqdisco.doctor._run", return_value=(0, "")) as run,
    ):
        report = DoctorReport()
        check_external_tools(report, {})
    assert report.by_name()["tool:acdi"].status == "ok"
    assert not any(str(fake) in str(c.args) for c in run.call_args_list)


def test_fetch_acdi_refuses_unpinned_architectures(tmp_path):
    from pqdisco import doctor

    with (
        patch.object(doctor, "third_party_dir", lambda: tmp_path),
        patch.object(doctor, "_os_family", lambda: "linux"),
        patch.object(doctor.platform, "machine", lambda: "armv7l"),
        patch.object(doctor.urllib.request, "urlopen", side_effect=AssertionError("no download")),
    ):
        result = doctor._fetch_acdi()
    assert not result.ok and "no pinned acdi" in result.detail


def test_disable_cwd_exe_search_only_on_windows(monkeypatch):
    from pqdisco import proc

    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    monkeypatch.setattr(proc.sys, "platform", "linux")
    proc.disable_cwd_exe_search()
    assert "NoDefaultCurrentDirectoryInExePath" not in proc.os.environ
    monkeypatch.setattr(proc.sys, "platform", "win32")
    proc.disable_cwd_exe_search()
    assert proc.os.environ["NoDefaultCurrentDirectoryInExePath"] == "1"


def test_collect_uses_doctor_acdi_resolution(tmp_path):
    from pqdisco import run_collectors

    on_path = tmp_path / "acdi"
    on_path.write_bytes(b"x")
    calls = []
    with (
        patch("pqdisco.doctor._try_import", return_value=(False, "")),
        patch("pqdisco.doctor.third_party_dir", lambda: tmp_path / "empty"),
        patch("pqdisco.doctor.user_data_dir", lambda: tmp_path / "user"),
        patch("pqdisco.doctor.shutil.which", lambda n: str(on_path) if n == "acdi" else None),
        patch.object(run_collectors, "_run", lambda cmd, *a, **k: calls.append(cmd)),
    ):
        run_collectors.run_acdi(
            {"tools": {"acdi_path": str(tmp_path / "missing")}, "scan_paths": [str(tmp_path)]}, tmp_path
        )
    assert calls and calls[0][0] == str(on_path)


def test_gtk_discovery_ignores_workspace(tmp_path):
    from pqdisco import doctor

    planted = tmp_path / "gtk" / "bin"
    planted.mkdir(parents=True)
    (planted / "libgobject-2.0-0.dll").write_bytes(b"x")
    with (
        patch.object(doctor, "third_party_dir", lambda: tmp_path),
        patch.object(doctor, "_is_windows", lambda: True),
        patch.dict(doctor.os.environ, {"GTK_BIN": ""}),
    ):
        assert doctor._discover_gtk_bin() != planted


def test_run_acdi_uses_upstream_cli_and_converts_cbom(tmp_path):
    import json

    from pqdisco import merge, run_collectors

    acdi = tmp_path / "acdi"
    acdi.write_bytes(b"x")
    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "RSA-2048",
                "cryptoProperties": {"assetType": "certificate", "algorithmProperties": {"primitive": "pke"}},
                "evidence": {"occurrences": [{"location": "/etc/ssl/server.pem"}]},
                "properties": [{"name": "acdi:quantum_safe", "value": "VULNERABLE"},
                               {"name": "acdi:hndl_risk", "value": "CRITICAL"}],
            },
            {"type": "library", "name": "ignored"},
        ],
    }
    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(cmd)
        Path(cmd[cmd.index("-o") + 1]).write_text(json.dumps(cbom), encoding="utf-8")

    out_raw = tmp_path / "raw"
    out_raw.mkdir()
    with (
        patch("pqdisco.doctor.resolve_acdi_path", return_value=acdi),
        patch.object(run_collectors, "_run", fake_run),
    ):
        out = run_collectors.run_acdi({"scan_paths": ["/etc/ssl", "/opt/app"]}, out_raw, customer_id="acme")

    assert [c[:3] for c in calls] == [[str(acdi), "scan", "/etc/ssl"], [str(acdi), "scan", "/opt/app"]]
    assert all(c[c.index("--format") + 1] == "cyclonedx-1.7" and "--path" not in c for c in calls)
    assert out == out_raw / "acdi_acme.jsonl"
    merged = merge.merge_dir(out_raw, customer_id="acme")
    assert {f["surface"] for f in merged} == {"cert"}
    assert any("RSA-2048" in f["algorithms"] and f["evidence"]["hndl_risk"] == "CRITICAL" for f in merged)


def test_run_acdi_skips_without_scan_paths(tmp_path):
    from pqdisco import run_collectors

    with (
        patch("pqdisco.doctor.resolve_acdi_path", return_value=tmp_path / "acdi"),
        patch.object(run_collectors, "_run", side_effect=AssertionError("must not run")),
    ):
        assert run_collectors.run_acdi({}, tmp_path) is None


def test_run_acdi_timeout_skips_path_and_keeps_others(tmp_path):
    import json
    import subprocess

    from pqdisco import run_collectors

    cbom = {"components": [{"type": "cryptographic-asset", "name": "AES-128",
                            "cryptoProperties": {"assetType": "algorithm"}}]}

    def fake_run(cmd, *a, **k):
        if cmd[2] == "/slow":
            raise subprocess.TimeoutExpired(cmd, 600)
        Path(cmd[cmd.index("-o") + 1]).write_text(json.dumps(cbom), encoding="utf-8")

    with (
        patch("pqdisco.doctor.resolve_acdi_path", return_value=tmp_path / "acdi"),
        patch.object(run_collectors, "_run", fake_run),
    ):
        out = run_collectors.run_acdi({"scan_paths": ["/slow", "/fast"]}, tmp_path)
    assert "AES-128" in out.read_text(encoding="utf-8")


def test_fetch_testssl_rejects_unpinned_commit(tmp_path):
    from pqdisco import doctor

    def fake_run(cmd, **k):
        if "clone" in cmd:
            dest = Path(cmd[-1])
            dest.mkdir(parents=True)
            (dest / "testssl.sh").write_text("#!/bin/bash\n")
            return 0, ""
        return 0, "0" * 40

    with (
        patch.object(doctor, "third_party_dir", lambda: tmp_path),
        patch.object(doctor.shutil, "which", lambda n: "git" if n == "git" else None),
        patch.object(doctor, "_run", fake_run),
    ):
        result = doctor._fetch_testssl()
    assert not result.ok and "pinned commit" in result.detail
    assert not (tmp_path / "testssl.sh").exists()


def test_gtk_installer_not_run_on_sha256_mismatch(tmp_path):
    from pqdisco import doctor

    with (
        patch.object(doctor, "_discover_gtk_bin", lambda: None),
        patch.object(doctor, "_is_windows", lambda: True),
        patch.object(doctor.shutil, "which", lambda n: None),
        patch.object(doctor.urllib.request, "urlopen", lambda *a, **k: _FakeResp(b"tampered")),
        patch.object(doctor, "_run", side_effect=AssertionError("installer must not run")),
    ):
        result = doctor._install_gtk_native()
    assert not result.ok and "sha256 mismatch" in result.detail


def test_run_acdi_unrunnable_binary_does_not_abort_collect(tmp_path):
    from pqdisco import run_collectors

    with (
        patch("pqdisco.doctor.resolve_acdi_path", return_value=tmp_path / "acdi"),
        patch.object(run_collectors, "_run", side_effect=OSError(8, "Exec format error")),
    ):
        out = run_collectors.run_acdi({"scan_paths": ["/a", "/b"]}, tmp_path)
    assert out is not None and out.read_text(encoding="utf-8") == ""


def test_resolve_acdi_ignores_other_os_binary(tmp_path):
    from pqdisco import doctor

    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "acdi.exe").write_bytes(b"x")
    with (
        patch.object(doctor, "third_party_dir", lambda: tmp_path),
        patch.object(doctor, "user_data_dir", lambda: tmp_path / "user"),
        patch.object(doctor, "_is_windows", lambda: False),
        patch.object(doctor.shutil, "which", lambda n: None),
        patch.dict(doctor.os.environ, {"ACDI_PATH": ""}),
    ):
        assert doctor.resolve_acdi_path({}) is None


def test_artifact_scan_output_is_merged_for_its_customer(tmp_path):
    from pqdisco import merge
    from pqdisco.schema import dumps_jsonl, make_finding

    f = make_finding(host="h1", surface="cert", algorithms=["RSA-2048"], collector="artifact_scan", key="k")
    (tmp_path / "artifact_scan_acme.jsonl").write_text(dumps_jsonl([f]), encoding="utf-8")
    (tmp_path / "artifact_scan_other.jsonl").write_text(dumps_jsonl([{**f, "key": "o"}]), encoding="utf-8")
    assert merge.customer_id_from_filename("artifact_scan_acme.jsonl") == "acme"
    merged = merge.merge_dir(tmp_path, customer_id="acme")
    assert len(merged) == 1 and merged[0]["algorithms"] == ["RSA-2048"]


def test_collect_refuses_remote_devices_without_authorization(tmp_path):
    import argparse

    import yaml

    from pqdisco import cli

    prof = tmp_path / "p.yaml"
    prof.write_text(yaml.safe_dump({
        "customer": {"id": "acme"},
        "devices": [{"name": "srv", "hostname": "srv.acme.example", "collection": "remote_ssh"}],
    }), encoding="utf-8")
    args = argparse.Namespace(profile=str(prof), out=str(tmp_path / "out"), self_test=False, run_id=None,
                              allow_missing_agents=False, allow_unsigned_agents=False)
    with patch("pqdisco.cli.collect_host", side_effect=AssertionError("must not collect")):
        assert cli.cmd_collect(args) == 2


def test_collect_refuses_agent_devices(tmp_path):
    import argparse

    import yaml

    from pqdisco import cli

    prof = tmp_path / "p.yaml"
    prof.write_text(yaml.safe_dump({
        "customer": {"id": "acme"},
        "devices": [{"name": "srv", "hostname": "srv.acme.example", "collection": "agent"}],
    }), encoding="utf-8")
    args = argparse.Namespace(profile=str(prof), out=str(tmp_path / "out"), self_test=False, run_id=None)
    with patch("pqdisco.cli.collect_host", side_effect=AssertionError("must not collect")):
        assert cli.cmd_collect(args) == 2


def test_tools_fall_back_to_per_user_third_party(tmp_path):
    from pqdisco import doctor

    user = tmp_path / "user"
    (user / "third_party" / "bin").mkdir(parents=True)
    acdi = user / "third_party" / "bin" / "acdi"
    acdi.write_bytes(b"x")
    (user / "third_party" / "testssl.sh").mkdir()
    testssl = user / "third_party" / "testssl.sh" / "testssl.sh"
    testssl.write_text("#!/bin/bash\n")
    with (
        patch.object(doctor, "third_party_dir", lambda: tmp_path / "ws" / "third_party"),
        patch.object(doctor, "user_data_dir", lambda: user),
        patch.object(doctor, "_is_windows", lambda: False),
        patch.object(doctor.shutil, "which", lambda n: None),
        patch.dict(doctor.os.environ, {"ACDI_PATH": ""}),
    ):
        assert doctor.resolve_acdi_path({}) == acdi
        assert doctor.resolve_testssl_path({}) == testssl


def test_main_reports_subprocess_timeout_cleanly(capsys):
    import argparse
    import subprocess

    import pytest

    from pqdisco import cli

    def boom(_args):
        raise subprocess.TimeoutExpired(["C:/Py/python.exe", "C:/kit/collect_host_crypto.py", "-o", "x"], 600)

    parser = argparse.ArgumentParser()
    parser.set_defaults(func=boom)
    with patch.object(cli, "build_parser", lambda *a, **k: parser), pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code == 124
    err = capsys.readouterr().err
    assert "collect_host_crypto.py did not finish" in err and "PQDISCO_SUBPROCESS_TIMEOUT" in err


def test_interrupt_kills_tracked_child_process():
    import subprocess
    import sys
    import time

    import pytest

    from pqdisco import proc

    started = {}

    class InterruptedPopen(subprocess.Popen):
        """Interrupts only the first (target) child; taskkill etc. run normally."""

        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            started.setdefault("p", self)

        def communicate(self, *a, **k):
            if self is started["p"]:
                raise KeyboardInterrupt
            return super().communicate(*a, **k)

    try:
        with patch.object(proc.subprocess, "Popen", InterruptedPopen), pytest.raises(KeyboardInterrupt):
            proc.tracked_completed_process([sys.executable, "-c", "import time; time.sleep(60)"], timeout=None)
        child = started["p"]
        assert child.args[0] == sys.executable
        for _ in range(50):
            if child.poll() is not None:
                break
            time.sleep(0.1)
        assert child.poll() is not None
    finally:
        if "p" in started and started["p"].poll() is None:
            started["p"].kill()


def test_empty_workspace_bin_with_acdi_elsewhere_needs_no_dirs_fix(tmp_path):
    from pqdisco import doctor

    (tmp_path / "bin").mkdir()
    acdi = tmp_path / "elsewhere" / "acdi"
    acdi.parent.mkdir()
    acdi.write_bytes(b"x")
    with (
        patch.object(doctor, "third_party_dir", lambda: tmp_path),
        patch.object(doctor, "_resolve_acdi", lambda _p: acdi),
    ):
        report = doctor.DoctorReport()
        doctor.check_external_tools(report, {})
        assert report.by_name()["tool:third_party_bin"].status == OK
        assert "dirs" not in doctor.plan_fixes(report)
