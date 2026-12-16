"""Environment health checks for pqdisco (``pqdisco doctor``).

Cross-platform: Windows, Linux, and macOS — validates local runtime and
readiness of collectors meant for every supported host OS.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import importlib.metadata
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from pqdisco import plugins
from pqdisco.proc import disable_cwd_exe_search
from pqdisco.paths import (
    collectors_dir,
    examples_dir,
    resources_root,
    rules_dir,
    third_party_dir,
    user_data_dir,
    workspace_root,
)


OK = "ok"
WARN = "warn"
FAIL = "fail"

_GTK_WIN64_URL = (
    "https://github.com/tschoonj/GTK-for-Windows-Runtime-Environment-Installer/"
    "releases/download/2022-01-04/gtk3-runtime-3.24.31-2022-01-04-ts-win64.exe"
)
# Upstream publishes no checksum for this asset; pinned from a verified download.
_GTK_WIN64_SHA256 = "d05e1488ca0e6ffaabb579bbeb82113c099152ca4260ebc63084b0dd174d4558"
_TESTSSL_TAG = "v3.2.5"
_TESTSSL_COMMIT = "4f17be931a9d60f3f987975aea8221f1a8eaf7aa"
_GTK_WIN_DEFAULT_BIN = Path(r"C:\Program Files\GTK3-Runtime Win64\bin")
_ACDI_VERSION = "v0.5.2"
_ACDI_DOWNLOAD_BASE = f"https://github.com/vral-parmar/acdi/releases/download/{_ACDI_VERSION}"
# Bump together with _ACDI_VERSION; digests from the upstream release's SHA256SUMS.txt.
_ACDI_ASSETS: dict[tuple[str, str], tuple[str, str]] = {
    ("windows", "x86_64"): (
        "acdi-x86_64-pc-windows-msvc.exe",
        "7a6d2a81ee9cab5545ccce9c443c7c84cd15186d1e2346bf9d4d63163ca48e20",
    ),
    ("linux", "x86_64"): (
        "acdi-x86_64-unknown-linux-musl",
        "56f4b4bd6f36725f0babb477d3944e885dccdb9a8c817b8a094a2214d5ec4011",
    ),
    ("linux", "aarch64"): (
        "acdi-aarch64-unknown-linux-musl",
        "655e460112f2f47487141b4766a3965319ecf8a3a2f0a1687b49a12246b90cb0",
    ),
    ("macos", "x86_64"): (
        "acdi-x86_64-apple-darwin",
        "545ad923e580151957d9ab56ecfb793958a16078a33f8ac3447446fa47ded3df",
    ),
    ("macos", "aarch64"): (
        "acdi-aarch64-apple-darwin",
        "1d89b6aa9d6670dd74eec57646c592d7e02fefef9706ed81e37ed4bfce3337fa",
    ),
}
_TESTSSL_GIT = "https://github.com/testssl/testssl.sh.git"

# WeasyPrint native package sets per family (best-effort autofix).
_WEASY_APT = [
    "libpango-1.0-0",
    "libpangocairo-1.0-0",
    "libgdk-pixbuf-2.0-0",
    "libffi-dev",
    "shared-mime-info",
    "fonts-dejavu-core",
]
_WEASY_DNF = ["pango", "gdk-pixbuf2", "libffi-devel", "shared-mime-info", "dejavu-sans-fonts"]
_WEASY_PACMAN = ["pango", "gdk-pixbuf2", "libffi", "shared-mime-info", "ttf-dejavu"]
_WEASY_BREW = ["pango", "gdk-pixbuf", "libffi", "glib"]

COLLECTOR_SPECS: list[tuple[str, str, str, str]] = [
    # name, relpath, kind, family: windows|unix|any
    ("collector:windows.host", "windows/Collect-HostCrypto.ps1", "ps1", "windows"),
    ("collector:windows.enterprise", "windows/Collect-EnterpriseSurfaces.ps1", "ps1", "windows"),
    ("collector:unix.py", "unix/collect_host_crypto.py", "py", "unix"),
    ("collector:unix.sh", "unix/collect_host_crypto.sh", "sh", "unix"),
    ("collector:network.probe", "network/tls_ssh_probe.py", "py", "any"),
    ("collector:vendor.fingerprint", "vendor/fingerprint_vendors.py", "py", "any"),
    ("collector:azure.posture", "cloud/azure/collect_azure_posture.py", "py", "any"),
]


@dataclass
class CheckResult:
    name: str
    status: str
    detail: str


@dataclass
class DoctorReport:
    checks: list[CheckResult] = field(default_factory=list)

    def add(self, name: str, status: str, detail: str) -> None:
        self.checks.append(CheckResult(name=name, status=status, detail=detail))

    @property
    def failed(self) -> list[CheckResult]:
        return [c for c in self.checks if c.status == FAIL]

    @property
    def warned(self) -> list[CheckResult]:
        return [c for c in self.checks if c.status == WARN]

    @property
    def healthy(self) -> bool:
        return not self.failed

    def by_name(self) -> dict[str, CheckResult]:
        return {c.name: c for c in self.checks}


@dataclass
class FixResult:
    name: str
    ok: bool
    detail: str


def _os_family() -> str:
    system = platform.system().lower()
    if system == "windows" or os.name == "nt":
        return "windows"
    if system == "darwin":
        return "macos"
    return "linux"


def _is_windows() -> bool:
    return _os_family() == "windows"


def _is_macos() -> bool:
    return _os_family() == "macos"


def _pkg_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _try_import(module: str) -> tuple[bool, str]:
    try:
        mod = importlib.import_module(module)
        ver = getattr(mod, "__version__", None)
        if not isinstance(ver, str):
            ver = _pkg_version(module.split(".")[0])
        return True, ver or "imported"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def _run(cmd: list[str], *, timeout: int = 600, cwd: Path | None = None, env: dict[str, str] | None = None) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
        out = (completed.stdout or "") + (completed.stderr or "")
        return completed.returncode, out.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)


def _load_profile_dict(profile_path: Path | None) -> dict[str, Any]:
    if profile_path is None or not profile_path.is_file():
        return {}
    try:
        import yaml
        from pqdisco.profile import expand_profile

        from pqdisco.fsutil import read_yaml

        raw = read_yaml(profile_path) or {}
        return expand_profile(raw)
    except Exception:  # noqa: BLE001
        return {}


def _source_checkout() -> Path | None:
    """Project dir when pqdisco runs from a src-layout checkout (editable install), else None."""
    project = Path(__file__).resolve().parents[2]
    pyproject = project / "pyproject.toml"
    try:
        if pyproject.is_file() and 'name = "pqdisco"' in pyproject.read_text(encoding="utf-8"):
            return project
    except OSError:
        pass
    return None


def pip_target(spec: str = "") -> list[str]:
    """pip arguments that install pqdisco extras without replacing an editable checkout."""
    extras = f"[{spec}]" if spec else ""
    checkout = _source_checkout()
    if checkout is not None:
        return ["-e", f"{checkout}{extras}"]
    return [f"pqdisco{extras}"]


def pip_hint(spec: str = "") -> str:
    return "pip install " + " ".join(f'"{a}"' if "[" in a else a for a in pip_target(spec))


def _pip_install(spec: str) -> FixResult:
    if spec.startswith("pkg:"):
        pkgs = spec[4:].split()
        cmd = [sys.executable, "-m", "pip", "install", *pkgs]
        label = " ".join(pkgs)
    else:
        cmd = [sys.executable, "-m", "pip", "install", *pip_target(spec)]
        label = " ".join(cmd[4:])
    code, out = _run(cmd, timeout=900)
    tail = out[-500:] if out else ""
    if code == 0:
        return FixResult("pip", True, f"installed {label}")
    return FixResult("pip", False, f"pip failed ({code}): {tail}")


def _playwright_install_chromium() -> FixResult:
    pip_result = _pip_install("pkg:playwright")
    if not pip_result.ok:
        return FixResult(
            "playwright_chromium",
            False,
            f"playwright package install failed — {pip_result.detail}",
        )
    # Prefer --with-deps so Docker/minimal hosts pull browser OS libs (e.g. libatomic).
    code, out = _run(
        [sys.executable, "-m", "playwright", "install", "--with-deps", "chromium"],
        timeout=900,
    )
    if code != 0:
        # Non-root containers often cannot apt-install deps; retry browser-only.
        code, out = _run([sys.executable, "-m", "playwright", "install", "chromium"], timeout=900)
    tail = out[-500:] if out else ""
    if code == 0:
        return FixResult("playwright_chromium", True, "playwright install chromium completed")
    return FixResult("playwright_chromium", False, f"playwright install failed ({code}): {tail}")


def _ensure_dirs() -> FixResult:
    root = workspace_root()
    created: list[str] = []
    for rel in (
        "out",
        "out/raw",
        "out/scored",
        "out/report",
        "profiles",
        "third_party/bin",
        "third_party/testssl.sh",
    ):
        path = root / rel
        if not path.exists():
            path.mkdir(parents=True, exist_ok=True)
            created.append(rel)
    if created:
        return FixResult("dirs", True, "created " + ", ".join(created))
    return FixResult("dirs", True, "layout directories already present")


def _prepend_path(directory: Path) -> None:
    if not directory.is_dir():
        return
    current = os.environ.get("PATH", "")
    parts = current.split(os.pathsep) if current else []
    resolved = str(directory)
    if resolved not in parts:
        os.environ["PATH"] = resolved + (os.pathsep + current if current else "")
    if hasattr(os, "add_dll_directory") and _is_windows():
        try:
            os.add_dll_directory(resolved)
        except (OSError, FileNotFoundError):
            pass


def _discover_gtk_bin() -> Path | None:
    candidates = [
        Path(os.environ.get("GTK_BIN", "")) if os.environ.get("GTK_BIN") else None,
        _GTK_WIN_DEFAULT_BIN,
        Path(r"C:\Program Files\GTK3-Runtime Win64\bin"),
        Path(r"C:\Program Files (x86)\GTK3-Runtime Win64\bin"),
        Path("/opt/homebrew/lib"),
        Path("/usr/local/lib"),
        Path("/usr/lib"),
        Path("/usr/lib/x86_64-linux-gnu"),
        Path("/usr/lib/aarch64-linux-gnu"),
    ]
    for cand in candidates:
        if not cand:
            continue
        if _is_windows():
            if (cand / "libgobject-2.0-0.dll").is_file() or any(cand.glob("libgobject*.dll")):
                return cand
        else:
            # On Unix, libraries are usually on the default linker path; presence of pkg hints readiness
            if any(cand.glob("libgobject-2.0.so*")) or any(cand.glob("libpango-1.0.so*")):
                return cand
            if any(cand.glob("libgobject-2.0*.dylib")) or any(cand.glob("libpango-1.0*.dylib")):
                return cand
    which = shutil.which("gdbus") or shutil.which("pango-view") or shutil.which("gdk-pixbuf-query-loaders")
    if which:
        return Path(which).resolve().parent
    return None


def _sudo_prefix() -> list[str]:
    if hasattr(os, "geteuid") and os.geteuid() == 0:  # type: ignore[attr-defined]
        return []
    sudo = shutil.which("sudo")
    return [sudo] if sudo else []


def _pkg_manager_install(packages: list[str]) -> FixResult:
    """Install OS packages via apt/dnf/yum/pacman/zypper/brew."""
    if _is_macos():
        brew = shutil.which("brew")
        if not brew:
            return FixResult("pkgs", False, "Homebrew not found — install from https://brew.sh then re-run doctor --fix")
        code, out = _run([brew, "install", *packages], timeout=1200)
        if code == 0:
            return FixResult("pkgs", True, f"brew install {' '.join(packages)}")
        return FixResult("pkgs", False, f"brew failed ({code}): {out[-400:]}")

    managers: list[tuple[str, list[str]]] = []
    if shutil.which("apt-get"):
        managers.append(("apt-get", [*_sudo_prefix(), "apt-get", "install", "-y", *packages]))
    if shutil.which("dnf"):
        managers.append(("dnf", [*_sudo_prefix(), "dnf", "install", "-y", *packages]))
    if shutil.which("yum"):
        managers.append(("yum", [*_sudo_prefix(), "yum", "install", "-y", *packages]))
    if shutil.which("pacman"):
        managers.append(("pacman", [*_sudo_prefix(), "pacman", "-Sy", "--noconfirm", *packages]))
    if shutil.which("zypper"):
        managers.append(("zypper", [*_sudo_prefix(), "zypper", "--non-interactive", "install", *packages]))

    if not managers:
        return FixResult("pkgs", False, "no supported package manager (apt/dnf/yum/pacman/zypper/brew)")

    name, cmd = managers[0]
    # apt may need update first
    if name == "apt-get":
        _run([*_sudo_prefix(), "apt-get", "update", "-y"], timeout=600)
    code, out = _run(cmd, timeout=1200)
    if code == 0:
        return FixResult("pkgs", True, f"{name} install {' '.join(packages)}")
    if (not _sudo_prefix()) and ("Permission denied" in out or "root" in out.lower()):
        return FixResult("pkgs", False, f"{name} needs root/sudo: {out[-300:]}")
    return FixResult("pkgs", False, f"{name} failed ({code}): {out[-400:]}")


def _install_gtk_native() -> FixResult:
    """Install WeasyPrint GTK/Pango native deps for the current OS."""
    existing = _discover_gtk_bin()
    if existing and not _is_windows():
        return FixResult("gtk", True, f"GTK/Pango libs detected near {existing}")
    if existing and _is_windows():
        _prepend_path(existing)
        return FixResult("gtk", True, f"GTK already present at {existing}; PATH updated for this process")

    if _is_windows():
        winget = shutil.which("winget")
        if winget:
            for pkg in ("GTK3Runtime.GTK3Runtime", "tschoonj.GTK3Runtime", "Gnome.GTK"):
                code, _out = _run(
                    [
                        winget,
                        "install",
                        "-e",
                        "--id",
                        pkg,
                        "--accept-package-agreements",
                        "--accept-source-agreements",
                    ],
                    timeout=900,
                )
                if code == 0:
                    found = _discover_gtk_bin()
                    if found:
                        _prepend_path(found)
                        return FixResult("gtk", True, f"installed via winget ({pkg}) at {found}")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                installer = Path(tmp) / "gtk3-runtime.exe"
                print(f"Downloading GTK3 runtime from {_GTK_WIN64_URL} ...")
                req = urllib.request.Request(_GTK_WIN64_URL, headers={"User-Agent": "pqdisco-doctor"})
                with urllib.request.urlopen(req, timeout=300) as resp:  # noqa: S310
                    data = resp.read()
                actual = hashlib.sha256(data).hexdigest()
                if actual != _GTK_WIN64_SHA256:
                    return FixResult("gtk", False, f"GTK installer sha256 mismatch (got {actual}); not run")
                installer.write_bytes(data)
                code, out = _run([str(installer), "/S"], timeout=900)
                found = _discover_gtk_bin()
                if found:
                    _prepend_path(found)
                    return FixResult("gtk", True, f"installed GTK3 runtime to {found}")
                if code == 0:
                    return FixResult(
                        "gtk",
                        False,
                        "GTK installer finished but libgobject DLL not found — open a new shell and re-run doctor",
                    )
                return FixResult("gtk", False, f"GTK installer failed ({code}): {out[-400:]}")
        except Exception as exc:  # noqa: BLE001
            return FixResult("gtk", False, f"GTK auto-install failed: {exc}")

    if _is_macos():
        return _pkg_manager_install(_WEASY_BREW)

    # Linux
    if shutil.which("apt-get"):
        return _pkg_manager_install(_WEASY_APT)
    if shutil.which("dnf") or shutil.which("yum"):
        return _pkg_manager_install(_WEASY_DNF)
    if shutil.which("pacman"):
        return _pkg_manager_install(_WEASY_PACMAN)
    return FixResult(
        "gtk",
        False,
        "install WeasyPrint native deps manually — see https://doc.courtbouillon.org/weasyprint/stable/first_steps.html",
    )


def _install_openssl_host() -> FixResult:
    if shutil.which("openssl"):
        return FixResult("openssl", True, "openssl already on PATH")

    if _is_windows():
        winget = shutil.which("winget")
        if not winget:
            return FixResult("openssl", False, "winget not available; install OpenSSL manually")
        for pkg in ("ShiningLight.OpenSSL.Light", "ShiningLight.OpenSSL", "FireDaemon.OpenSSL"):
            code, _out = _run(
                [
                    winget,
                    "install",
                    "-e",
                    "--id",
                    pkg,
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                ],
                timeout=900,
            )
            if code == 0:
                for cand in (
                    Path(r"C:\Program Files\OpenSSL-Win64\bin"),
                    Path(r"C:\Program Files\FireDaemon OpenSSL 3\bin"),
                ):
                    _prepend_path(cand)
                if shutil.which("openssl"):
                    return FixResult("openssl", True, f"installed via winget ({pkg})")
                return FixResult("openssl", True, f"installed via winget ({pkg}); may need a new shell for PATH")
        return FixResult("openssl", False, "could not install OpenSSL via winget")

    if _is_macos():
        return _pkg_manager_install(["openssl"])

    return _pkg_manager_install(["openssl"])


def _third_party_roots() -> list[Path]:
    """Workspace third_party/, then the per-user one (where `doctor --fix` installs outside a workspace)."""
    roots = [third_party_dir()]
    shared = user_data_dir() / "third_party"
    if shared != roots[0]:
        roots.append(shared)
    return roots


def _resolve_acdi(profile: dict[str, Any]) -> Path | None:
    tools = profile.get("tools") or {}
    candidates: list[Path] = []
    for raw in (tools.get("acdi_path"), os.environ.get("ACDI_PATH")):
        if raw:
            candidates.append(Path(str(raw)))
    exe = "acdi.exe" if _is_windows() else "acdi"
    candidates.extend(root / "bin" / exe for root in _third_party_roots())
    which = shutil.which("acdi")
    if which:
        candidates.append(Path(which))
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def resolve_acdi_path(profile: dict[str, Any]) -> Path | None:
    """Public resolver for acdi, shared by doctor and collect."""
    return _resolve_acdi(profile)


def resolve_testssl_path(profile: dict[str, Any]) -> Path | None:
    """Public resolver for testssl.sh (collector enrichment)."""
    return _resolve_testssl(profile)


def _resolve_testssl(profile: dict[str, Any]) -> Path | None:
    tools = profile.get("tools") or {}
    candidates: list[Path] = []
    if tools.get("testssl_path"):
        candidates.append(Path(str(tools["testssl_path"])))
    for tp in _third_party_roots():
        candidates.extend([tp / "testssl.sh" / "testssl.sh", tp / "bin" / "testssl.sh"])
    which = shutil.which("testssl.sh")
    if which:
        candidates.append(Path(which))
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _resolve_sslyze() -> tuple[str, str] | None:
    """Deep TLS probes import sslyze in this interpreter; a binary from another Python does not count."""
    ok, detail = _try_import("sslyze")
    if ok:
        return "module", detail
    return None


def _resolve_paramiko() -> tuple[str, str] | None:
    ok, detail = _try_import("paramiko")
    if ok:
        return "module", detail
    return None


def _snmp_api() -> str | None:
    """Which pysnmp high-level API is importable: v3arch asyncio (>=7), legacy sync, or None."""
    try:
        import pysnmp.hlapi.v3arch.asyncio as hl  # type: ignore[import-not-found]

        if hasattr(hl, "get_cmd"):
            return "v3arch_asyncio"
    except Exception:  # noqa: BLE001
        pass
    try:
        import pysnmp.hlapi as legacy  # type: ignore[import-not-found]

        if hasattr(legacy, "getCmd"):
            return "legacy_hlapi"
    except Exception:  # noqa: BLE001
        pass
    return None


def _check_snmp(report: DoctorReport, profile: dict[str, Any]) -> None:
    entries = [*(profile.get("devices") or []), *(profile.get("vendors") or [])]
    names = sorted({str(e.get("name") or e.get("ip") or "?") for e in entries
                    if isinstance(e, dict) and e.get("snmp_v3")})
    if not names:
        return
    api = _snmp_api()
    shown = ", ".join(names[:5]) + (" …" if len(names) > 5 else "")
    if api:
        report.add("tool:pysnmp", OK, f"{api} — SNMPv3 sysDescr for {shown}")
    else:
        report.add("tool:pysnmp", WARN,
                   f"snmp_v3 configured on {shown} but pysnmp is missing — {pip_hint('snmp')}")


def _fetch_acdi() -> FixResult:
    dest_dir = third_party_dir() / "bin"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / ("acdi.exe" if _is_windows() else "acdi")
    if dest.is_file():
        return FixResult("acdi", True, f"already present: {dest}")

    family = _os_family()
    machine = platform.machine().lower()
    arch = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}.get(machine)
    asset = _ACDI_ASSETS.get((family, arch)) if arch else None
    if asset is None:
        return FixResult(
            "acdi",
            False,
            f"no pinned acdi {_ACDI_VERSION} build for {family}/{machine}; install manually from "
            "https://github.com/vral-parmar/acdi/releases and set ACDI_PATH",
        )
    name, expected = asset
    part = dest.with_name(dest.name + ".part")
    try:
        print(f"Downloading acdi {_ACDI_VERSION} ({name}) ...")
        req = urllib.request.Request(f"{_ACDI_DOWNLOAD_BASE}/{name}", headers={"User-Agent": "pqdisco-doctor"})
        with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310
            data = resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return FixResult(
            "acdi", False, f"download failed ({exc}); install manually from https://github.com/vral-parmar/acdi/releases"
        )
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        return FixResult("acdi", False, f"sha256 mismatch for {name} (got {actual}); not installed")
    try:
        part.write_bytes(data)
        if not _is_windows():
            part.chmod(part.stat().st_mode | 0o111)
        part.replace(dest)
    except OSError as exc:
        part.unlink(missing_ok=True)
        return FixResult("acdi", False, f"could not write {dest}: {exc}")
    return FixResult("acdi", True, f"installed {dest} ({_ACDI_VERSION}, sha256 verified)")


def _fetch_testssl() -> FixResult:
    dest = third_party_dir() / "testssl.sh"
    script = dest / "testssl.sh"
    if script.is_file():
        return FixResult("testssl", True, f"already present: {script}")

    git = shutil.which("git")
    if not git:
        return FixResult("testssl", False, "git not on PATH; cannot clone testssl.sh")

    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and not script.is_file():
        shutil.rmtree(dest, ignore_errors=True)

    code, out = _run(
        [git, "clone", "--depth", "1", "--branch", _TESTSSL_TAG, _TESTSSL_GIT, str(dest)], timeout=600
    )
    if code == 0 and script.is_file():
        rc, head = _run([git, "-C", str(dest), "rev-parse", "HEAD"], timeout=60)
        if rc != 0 or (head.split() or [""])[0] != _TESTSSL_COMMIT:
            shutil.rmtree(dest, ignore_errors=True)
            return FixResult(
                "testssl", False, f"testssl.sh {_TESTSSL_TAG} is not at the pinned commit; removed clone"
            )
        if not _is_windows():
            try:
                script.chmod(script.stat().st_mode | 0o111)
            except OSError:
                pass
        return FixResult("testssl", True, f"cloned {_TESTSSL_TAG} to {dest} (commit verified)")
    return FixResult("testssl", False, f"git clone failed ({code}): {out[-400:]}")


def _powershell_exe() -> str | None:
    return shutil.which("pwsh") or shutil.which("powershell")


def _parse_ps1(path: Path) -> tuple[bool, str]:
    ps = _powershell_exe()
    if not ps:
        # Cross-kit: Windows collectors still ship on Unix merge hosts
        return True, "present (PowerShell not available — syntax not verified on this OS)"
    lit = str(path).replace("'", "''")
    cmd = (
        f"$e=$null; $t=$null; "
        f"[void][System.Management.Automation.Language.Parser]::ParseFile('{lit}', [ref]$t, [ref]$e); "
        f"if ($e) {{ $e | ForEach-Object {{ $_.ToString() }}; exit 1 }} else {{ 'ok' }}"
    )
    code, out = _run([ps, "-NoProfile", "-Command", cmd], timeout=60)
    if code == 0:
        return True, f"PowerShell parse OK ({Path(ps).name})"
    return False, out[-300:] or "parse failed"


def _check_py_collector(path: Path) -> tuple[bool, str]:
    """Syntax-check a collector without writing __pycache__ (Docker site-packages is often RO)."""
    try:
        source = path.read_bytes()
        compile(source, str(path), "exec")
    except SyntaxError as exc:
        return False, f"syntax error: {exc}"
    except OSError as exc:
        return False, f"unreadable: {exc}"
    # -B: never write __pycache__ (Docker site-packages is often read-only for the app user).
    code, out = _run([sys.executable, "-B", str(path), "--help"], timeout=30)
    if code == 0:
        return True, "compile + --help OK"
    if "unrecognized arguments" in out or "required" in out.lower() or "usage:" in out.lower():
        return True, "compile OK (CLI expects args)"
    return True, "compile OK"


def _to_bash_path(path: Path) -> str:
    resolved = path.resolve()
    s = str(resolved)
    if _is_windows() and len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        rest = s[2:].replace("\\", "/")
        if not rest.startswith("/"):
            rest = "/" + rest
        return f"/{drive}{rest}"
    return s


def _check_sh_collector(path: Path) -> tuple[bool, str]:
    bash = shutil.which("bash")
    if not bash:
        if _is_windows():
            return True, "present (bash not on PATH; Unix wrapper for Linux/macOS hosts)"
        return False, "bash not on PATH — required to validate/run unix/.sh collectors"
    bash_path = _to_bash_path(path) if _is_windows() else str(path)
    code, out = _run([bash, "-n", bash_path], timeout=30)
    if code == 0:
        return True, "bash -n OK"
    if _is_windows():
        # Git Bash often cannot see some Windows path mounts; presence still OK on Windows merge hosts
        return True, "present (Unix wrapper; run bash -n on Linux/macOS to fully validate)"
    return False, out[-300:] or "bash -n failed"


def _severity_for_collector(family: str, ok: bool) -> str:
    """Native-OS collectors FAIL when broken; foreign-OS collectors WARN (still must exist)."""
    if ok:
        return OK
    host = _os_family()
    if family == "any":
        return FAIL
    if family == "windows" and host == "windows":
        return FAIL
    if family == "unix" and host in {"linux", "macos"}:
        return FAIL
    # Cross-OS kit: foreign collector broken/unverified → WARN so doctor stays usable
    return WARN


def plan_fixes(report: DoctorReport) -> list[str]:
    by = report.by_name()
    actions: list[str] = []

    if any((c := by.get(n)) and c.status == FAIL for n in ("package:PyYAML", "package:pqdisco")):
        actions.append("pip_core")
    if any((c := by.get(n)) and c.status == FAIL for n in ("package:Jinja2", "package:weasyprint")):
        actions.append("pip_pdf")

    azure = by.get("tool:azure-identity")
    if azure and azure.status == FAIL:  # only when the profile enables Azure; the SDKs are large
        actions.append("pip_azure")

    sslyze = by.get("tool:sslyze")
    if sslyze and sslyze.status in {WARN, FAIL}:
        actions.append("pip_sslyze")

    paramiko = by.get("tool:paramiko")
    if paramiko and paramiko.status in {WARN, FAIL}:
        actions.append("pip_paramiko")

    out = by.get("out:writable")
    third = by.get("tool:third_party_bin")
    # Creating directories only helps when one is missing; an empty bin/ needs fetch_acdi instead.
    if (out and out.status == FAIL) or (third and third.status == WARN and not (third_party_dir() / "bin").is_dir()):
        actions.append("dirs")

    weasy = by.get("weasyprint:runtime")
    if weasy and weasy.status == FAIL:
        actions.append("gtk_native")

    pw = by.get("playwright:chromium")
    wp = by.get("package:weasyprint")
    if pw and pw.status in {WARN, FAIL} and wp and wp.status == OK:
        actions.append("playwright_chromium")

    openssl = by.get("host:openssl")
    if openssl and openssl.status in {WARN, FAIL}:
        actions.append("openssl_host")

    acdi = by.get("tool:acdi")
    if acdi and acdi.status in {WARN, FAIL}:
        actions.append("fetch_acdi")

    testssl = by.get("tool:testssl")
    if testssl and testssl.status in {WARN, FAIL}:
        actions.append("fetch_testssl")

    seen: set[str] = set()
    ordered: list[str] = []
    for a in actions:
        if a not in seen:
            seen.add(a)
            ordered.append(a)
    return ordered


_ACTION_LABELS = {
    "pip_core": "Reinstall pqdisco and its core dependencies",
    "pip_pdf": "Install PDF plugin dependencies (pip install weasyprint Jinja2)",
    "pip_azure": "Install Azure extras (pqdisco[azure])",
    "pip_sslyze": "Install sslyze for deep TLS probes (pip install sslyze)",
    "pip_paramiko": "Install paramiko for deep SSH KEX/cipher negotiation (pip install paramiko)",
    "dirs": "Create missing out/, profiles/, third_party directories",
    "gtk_native": "Install WeasyPrint GTK/Pango native runtime (Windows/Linux/macOS)",
    "playwright_chromium": "Install Playwright Chromium browser for PDF fallback (python -m playwright install chromium)",
    "openssl_host": "Install OpenSSL via winget/brew/apt/dnf",
    "fetch_acdi": "Download platform-matched acdi into third_party/bin",
    "fetch_testssl": "Clone testssl.sh into third_party/testssl.sh",
}


def describe_fixes(actions: list[str]) -> list[str]:
    return [_ACTION_LABELS.get(a, a) for a in actions]


def apply_fixes(actions: list[str], *, progress: Callable[[str], None] | None = None) -> list[FixResult]:
    log = progress or (lambda _m: None)
    results: list[FixResult] = []
    for action in actions:
        log(f"Fixing: {_ACTION_LABELS.get(action, action)}")
        if action == "pip_core":
            results.append(_pip_install(""))
        elif action == "pip_pdf":
            results.append(_pip_install("pkg:weasyprint Jinja2"))
        elif action == "pip_azure":
            results.append(_pip_install("azure"))
        elif action == "pip_sslyze":
            results.append(_pip_install("pkg:sslyze"))
        elif action == "pip_paramiko":
            results.append(_pip_install("pkg:paramiko"))
        elif action == "dirs":
            results.append(_ensure_dirs())
        elif action == "gtk_native":
            results.append(_install_gtk_native())
        elif action == "playwright_chromium":
            results.append(_playwright_install_chromium())
        elif action == "openssl_host":
            results.append(_install_openssl_host())
        elif action == "fetch_acdi":
            results.append(_fetch_acdi())
        elif action == "fetch_testssl":
            results.append(_fetch_testssl())
        else:
            results.append(FixResult(action, False, "unknown fix action"))
    return results


def prompt_autofix(actions: list[str], *, stdin_tty: bool | None = None) -> bool:
    if not actions:
        return False
    is_tty = sys.stdin.isatty() if stdin_tty is None else stdin_tty
    if not is_tty:
        return False
    print("")
    print("Auto-fixable issues detected:")
    for label in describe_fixes(actions):
        print(f"  - {label}")
    try:
        answer = input("Attempt automatic fixes now? [y/N]: ").strip().lower()
    except EOFError:
        return False
    return answer in {"y", "yes"}


def check_python(report: DoctorReport) -> None:
    from pqdisco.python_discovery import (
        MIN_VERSION,
        discover_python,
        format_search_order,
    )

    ver = sys.version_info
    detail = f"{platform.python_implementation()} {sys.version.split()[0]} ({sys.executable})"
    if ver < MIN_VERSION:
        found = discover_python()
        hint = f" — need Python >= {MIN_VERSION[0]}.{MIN_VERSION[1]}"
        if found is not None:
            hint += f"; discovered {found}"
        else:
            hint += f". Search order:\n{format_search_order()}"
        report.add("python", FAIL, f"{detail}{hint}")
        return
    report.add("python", OK, detail)
    # Surface alternate discovered interpreter when different from current
    found = discover_python()
    if found is not None and found.resolve() != Path(sys.executable).resolve():
        report.add(
            "python:discovered",
            OK,
            f"also found {found} (PATH and native installs are preferred)",
        )


def check_platform(report: DoctorReport) -> None:
    family = _os_family()
    report.add(
        "platform",
        OK,
        f"{platform.system()} {platform.release()} ({platform.machine()}) "
        f"family={family} node={platform.node()}",
    )
    supported = {"windows", "linux", "macos"}
    if family not in supported:
        report.add("platform:support", WARN, f"untested OS family={family}; collectors may need manual validation")
    else:
        report.add("platform:support", OK, f"supported OS family={family}")


def check_core_packages(report: DoctorReport) -> None:
    required = [
        ("yaml", "PyYAML"),
        ("pqdisco", "pqdisco"),
    ]
    for mod, label in required:
        ok, detail = _try_import(mod)
        if ok:
            report.add(f"package:{label}", OK, detail)
        else:
            report.add(f"package:{label}", FAIL, f"missing/broken — {detail}")

    if plugins.pdf_renderer() is None:
        return
    ok_j, detail_j = _try_import("jinja2")
    if ok_j:
        report.add("package:Jinja2", OK, detail_j)
    else:
        report.add("package:Jinja2", FAIL, f"missing — required by the PDF plugin: pip install Jinja2 ({detail_j})")

    ver_w = _pkg_version("weasyprint")
    if ver_w:
        report.add("package:weasyprint", OK, ver_w)
    else:
        report.add("package:weasyprint", FAIL, "missing — required by the PDF plugin: pip install weasyprint")


def check_layout(report: DoctorReport) -> None:
    res = resources_root()
    for d in (res, collectors_dir(), rules_dir(), examples_dir()):
        label = "resources" if d == res else d.name
        if d.is_dir():
            report.add(f"dir:{label}", OK, str(d))
        else:
            report.add(f"dir:{label}", FAIL, f"missing packaged data {d} — reinstall pqdisco")

    ws = workspace_root()
    report.add("workspace", OK if ws.is_dir() else WARN,
               str(ws) if ws.is_dir() else f"{ws} not created yet — run `pqdisco init` (or set PQDISCO_HOME)")

    example = examples_dir() / "customer_profile.example.yaml"
    if example.is_file():
        report.add("customer_profile.example", OK, str(example))
    else:
        report.add("customer_profile.example", FAIL, f"missing {example}")


def check_plugins(report: DoctorReport) -> None:
    found = plugins.installed()
    if not found:
        report.add("plugins", OK, "none installed (community edition)")
        return
    for group, names in found.items():
        report.add(f"plugins:{group.split('.', 1)[1]}", OK, ", ".join(names))
    for check in plugins.doctor_checks():
        try:
            check(report)
        except Exception as exc:  # noqa: BLE001
            report.add("plugins:doctor", FAIL, f"{getattr(check, '__name__', check)} raised {exc}")


def check_rules(report: DoctorReport) -> None:
    rdir = rules_dir()
    required = [
        "cnsa_algorithms.yaml",
        "vendor_roadmaps.yaml",
        "unsupported_equipment.yaml",
    ]
    missing = [n for n in required if not (rdir / n).is_file()]
    if missing:
        report.add("rules:files", FAIL, f"missing {missing} under {rdir}")
        return
    report.add("rules:files", OK, f"{len(required)} rule files in {rdir}")
    try:
        from pqdisco.score import load_rules

        rules = load_rules(rdir)
        cnsa = bool(rules.get("cnsa"))
        vendor = bool(rules.get("vendor"))
        unsupported = bool(rules.get("unsupported"))
        if cnsa and vendor and unsupported:
            report.add("rules:load", OK, "cnsa + vendor + unsupported parse OK")
        else:
            report.add(
                "rules:load",
                FAIL,
                f"parsed but incomplete cnsa={cnsa} vendor={vendor} unsupported={unsupported}",
            )
    except Exception as exc:  # noqa: BLE001
        report.add("rules:load", FAIL, str(exc))


def check_collectors(report: DoctorReport) -> None:
    """Verify every built-in collector exists and is ready for its target OS family."""
    cdir = collectors_dir()
    ready = 0
    win_ok = 0
    unix_ok = 0
    any_ok = 0
    win_total = unix_total = any_total = 0

    for name, rel, kind, family in COLLECTOR_SPECS:
        path = cdir / rel
        if family == "windows":
            win_total += 1
        elif family == "unix":
            unix_total += 1
        else:
            any_total += 1

        if not path.is_file():
            status = _severity_for_collector(family, ok=False)
            report.add(name, status, f"missing {path}")
            continue

        if kind == "ps1":
            ok, detail = _parse_ps1(path)
        elif kind == "py":
            ok, detail = _check_py_collector(path)
        else:
            ok, detail = _check_sh_collector(path)

        status = _severity_for_collector(family, ok=ok)
        # Missing foreign syntax tools still counts as present for kit completeness
        if path.is_file() and status != FAIL:
            ready += 1
            if family == "windows":
                win_ok += 1
            elif family == "unix":
                unix_ok += 1
            else:
                any_ok += 1
            report.add(name, OK if ok else WARN, f"{rel} [{family}] — {detail}")
        else:
            report.add(name, FAIL, f"{rel} [{family}] — {detail}")

    summary_status = OK if ready == len(COLLECTOR_SPECS) else FAIL
    # If only foreign-OS warnings, still OK for local host as long as native+any are good
    native_fail = any(
        c.status == FAIL
        for c in report.checks
        if c.name.startswith("collector:")
    )
    if native_fail:
        summary_status = FAIL
    elif ready == len(COLLECTOR_SPECS):
        summary_status = OK
    else:
        summary_status = WARN

    report.add(
        "collectors:summary",
        summary_status,
        f"{ready}/{len(COLLECTOR_SPECS)} collectors present/ready "
        f"(windows {win_ok}/{win_total}, unix {unix_ok}/{unix_total}, cross-platform {any_ok}/{any_total})",
    )
    report.add(
        "compat:windows-collectors",
        OK if win_ok == win_total else (WARN if win_ok else FAIL),
        f"{win_ok}/{win_total} Windows collectors ready for Windows hosts",
    )
    report.add(
        "compat:unix-collectors",
        OK if unix_ok == unix_total else (WARN if unix_ok else FAIL),
        f"{unix_ok}/{unix_total} Unix collectors ready for Linux/macOS hosts",
    )


def check_host_tools(report: DoctorReport) -> None:
    family = _os_family()

    # PowerShell: required on Windows; optional (pwsh) elsewhere for validating Windows collectors
    ps = _powershell_exe()
    if family == "windows":
        if ps:
            code, out = _run([ps, "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"], timeout=30)
            ver = (out or "").strip() if code == 0 else "unknown"
            status = OK
            detail = f"{ps} (PS {ver})"
            try:
                major = int(ver.split(".")[0])
                if major < 5:
                    status = FAIL
                    detail += " — need PowerShell 5.1+"
            except (ValueError, IndexError):
                pass
            report.add("host:powershell", status, detail)
        else:
            report.add("host:powershell", FAIL, "powershell/pwsh not on PATH")
    else:
        if ps:
            report.add("host:powershell", OK, f"{ps} (optional — helps validate Windows collectors)")
        else:
            report.add("host:powershell", WARN, "pwsh not on PATH (optional; Windows .ps1 syntax not verified here)")

    # Bash: required on Linux/macOS; optional on Windows (Git Bash)
    bash = shutil.which("bash")
    if family in {"linux", "macos"}:
        if bash:
            report.add("host:bash", OK, bash)
        else:
            report.add("host:bash", FAIL, "bash not on PATH (unix collectors require it)")
    else:
        if bash:
            report.add("host:bash", OK, f"{bash} (optional Git Bash / WSL helper)")
        else:
            report.add("host:bash", WARN, "bash not on PATH (needed to run testssl.sh / validate .sh on Windows)")

    openssl = shutil.which("openssl")
    if openssl:
        code, out = _run([openssl, "version"], timeout=15)
        report.add("host:openssl", OK, (out or openssl)[:120])
    else:
        status = FAIL if family in {"linux", "macos"} else WARN
        report.add("host:openssl", status, "openssl not on PATH (TLS/cert host checks limited)")

    ssh = shutil.which("ssh")
    if ssh:
        report.add("host:ssh", OK, ssh)
    else:
        report.add("host:ssh", WARN, "ssh client not on PATH")

    git = shutil.which("git")
    if git:
        report.add("host:git", OK, git)
    else:
        report.add("host:git", WARN, "git not on PATH (needed to auto-fetch testssl.sh)")

    # Package managers that enable autofix on this OS
    if family == "windows":
        winget = shutil.which("winget")
        report.add(
            "host:pkg-manager",
            OK if winget else WARN,
            winget or "winget not on PATH (limits OpenSSL/GTK auto-fix)",
        )
    elif family == "macos":
        brew = shutil.which("brew")
        report.add(
            "host:pkg-manager",
            OK if brew else WARN,
            brew or "brew not on PATH — install Homebrew for native dep autofix",
        )
    else:
        mgr = (
            shutil.which("apt-get")
            or shutil.which("dnf")
            or shutil.which("yum")
            or shutil.which("pacman")
            or shutil.which("zypper")
        )
        report.add(
            "host:pkg-manager",
            OK if mgr else WARN,
            mgr or "no apt/dnf/yum/pacman/zypper found (limits native dep autofix)",
        )


def check_external_tools(report: DoctorReport, profile: dict[str, Any]) -> None:
    tools = profile.get("tools") or {}
    azure_cfg = profile.get("azure") or {}
    azure_enabled = azure_cfg.get("enabled") is True
    sslyze_required = tools.get("sslyze_enabled") is True
    acdi_configured = bool(tools.get("acdi_path") or os.environ.get("ACDI_PATH"))
    testssl_configured = bool(tools.get("testssl_path"))

    acdi = _resolve_acdi(profile)
    bin_dir = third_party_dir() / "bin"
    if bin_dir.is_dir():
        entries = [p.name for p in bin_dir.iterdir() if p.is_file()]
        if entries:
            report.add("tool:third_party_bin", OK, f"{bin_dir} ({', '.join(sorted(entries)[:8])})")
        elif acdi:
            report.add("tool:third_party_bin", OK, f"empty {bin_dir} (acdi found at {acdi})")
        else:
            report.add("tool:third_party_bin", WARN, f"empty {bin_dir} — place the OS-matched acdi here")
    else:
        report.add("tool:third_party_bin", WARN, f"missing {bin_dir}")

    if acdi:
        # Never execute it here: it may come from an untrusted workspace's third_party/bin.
        report.add("tool:acdi", OK, str(acdi))
    else:
        status = FAIL if acdi_configured else WARN
        report.add(
            "tool:acdi",
            status,
            "not found — set tools.acdi_path / ACDI_PATH or place OS-matched binary in third_party/bin",
        )

    sslyze = _resolve_sslyze()
    if sslyze:
        kind, detail = sslyze
        report.add(
            "tool:sslyze",
            OK,
            f"{kind}:{detail} — preferred for pqdisco probe deep TLS enumeration",
        )
    else:
        status = FAIL if sslyze_required else WARN
        stray = shutil.which("sslyze")
        where = (
            f"not importable by {sys.executable} (found {stray} from another Python)"
            if stray
            else "not installed"
        )
        report.add(
            "tool:sslyze",
            status,
            f"{where} — deep TLS probes fall back to stdlib; run pqdisco doctor --fix or pip install sslyze",
        )

    paramiko = _resolve_paramiko()
    if paramiko:
        kind, detail = paramiko
        report.add(
            "tool:paramiko",
            OK,
            f"{kind}:{detail} — preferred for pqdisco probe deep SSH negotiation",
        )
    else:
        report.add(
            "tool:paramiko",
            WARN,
            "not installed — deep SSH probes fall back to banner/KEXINIT (confidence 0.4); pip install paramiko",
        )

    probes_cfg = profile.get("probes") or {}
    jump_raw = probes_cfg.get("jump_host") or profile.get("ssh_jump_host")
    if jump_raw and not paramiko:
        report.add(
            "probe:jump_host",
            WARN,
            "probes.jump_host is configured but paramiko is missing — jump SSH/TLS tunnels will not work; "
            "pip install paramiko",
        )

    _check_snmp(report, profile)

    probe_targets = bool(profile.get("tls_targets") or profile.get("ssh_targets"))
    if probe_targets and (not sslyze or not paramiko):
        missing = []
        if not sslyze:
            missing.append("sslyze")
        if not paramiko:
            missing.append("paramiko")
        report.add(
            "probe:deep_tools",
            WARN,
            f"profile lists TLS/SSH targets but missing deep probe tools: {', '.join(missing)} "
            "(pqdisco probe / pqdisco all use stdlib or banner fallback)",
        )

    testssl = _resolve_testssl(profile)
    if testssl:
        bash = shutil.which("bash")
        if bash or _is_windows():
            report.add("tool:testssl", OK, str(testssl) + (" (needs bash at runtime)" if not bash else ""))
        else:
            report.add("tool:testssl", WARN, f"{testssl} present but bash missing to execute it")
    else:
        status = FAIL if testssl_configured else WARN
        report.add(
            "tool:testssl",
            status,
            "not found — clone into third_party/testssl.sh or set tools.testssl_path (bash required)",
        )

    az = shutil.which("az")
    if az:
        code, out = _run([az, "version", "--output", "json"], timeout=45)
        ver = "az OK"
        if code == 0:
            try:
                data = json.loads(out)
                ver = f"azure-cli {data.get('azure-cli', 'ok')}"
            except json.JSONDecodeError:
                ver = (out or "az OK")[:80]
        report.add("tool:azure-cli", OK, f"{az} ({ver})")
    else:
        status = FAIL if azure_enabled else WARN
        report.add(
            "tool:azure-cli",
            status,
            "az not on PATH" + (" — required because azure.enabled=true" if azure_enabled else " (Win/Linux/macOS)"),
        )

    ok_ai, detail_ai = _try_import("azure.identity")
    if ok_ai:
        report.add("tool:azure-identity", OK, detail_ai)
    else:
        status = FAIL if azure_enabled else WARN
        report.add(
            "tool:azure-identity",
            status,
            f"not installed — {pip_hint('azure')}",
        )

    if azure_enabled and az:
        code_acct, out_acct = _run([az, "account", "show", "--output", "json"], timeout=45)
        if code_acct == 0:
            try:
                acct = json.loads(out_acct)
                sub = acct.get("name") or acct.get("id") or "subscription"
                report.add("tool:azure-login", OK, f"az account active ({sub})")
            except json.JSONDecodeError:
                report.add("tool:azure-login", OK, "az account show succeeded")
        else:
            report.add(
                "tool:azure-login",
                FAIL,
                "az login required (or set AZURE_CLIENT_ID/AZURE_CLIENT_SECRET/AZURE_TENANT_ID)",
            )
    elif azure_enabled:
        report.add("tool:azure-login", FAIL, "az CLI missing — cannot verify login")
    else:
        report.add("tool:azure-login", WARN, "skipped — azure.enabled is false")

    sdk_optional = (
        "azure.mgmt.web",
        "azure.mgmt.keyvault",
        "azure.mgmt.network",
        "azure.mgmt.storage",
        "azure.mgmt.sql",
        "azure.mgmt.cdn",
    )
    sdk_ok = sum(1 for m in sdk_optional if _try_import(m)[0])
    if sdk_ok == len(sdk_optional):
        report.add("tool:azure-mgmt-sdks", OK, f"all {len(sdk_optional)} management SDK modules importable")
    elif sdk_ok > 0:
        report.add(
            "tool:azure-mgmt-sdks",
            WARN,
            f"{sdk_ok}/{len(sdk_optional)} SDK modules present — az CLI JSON fallbacks cover the rest",
        )
    else:
        status = WARN
        report.add(
            "tool:azure-mgmt-sdks",
            status,
            "optional management SDKs not installed — collector uses az CLI only",
        )

    entra_inventory = azure_cfg.get("check_entra_apps") is True
    if azure_enabled and entra_inventory:
        if az:
            code_apps, _out_apps = _run(
                [az, "ad", "app", "list", "--query", "[0:1]", "-o", "json"],
                timeout=60,
            )
            if code_apps == 0:
                report.add(
                    "tool:azure-graph-entra",
                    OK,
                    "az ad app list OK — Directory.Read.All / Application.Read.All sufficient for credential metadata",
                )
            else:
                report.add(
                    "tool:azure-graph-entra",
                    WARN,
                    "Entra app/SP credential inventory needs Microsoft Graph read: grant Directory.Read.All "
                    "(and Application.Read.All for full app creds) then az login or service principal env vars",
                )
        else:
            report.add(
                "tool:azure-graph-entra",
                FAIL,
                "azure.check_entra_apps is true but az CLI missing — cannot query Graph via az rest/ad",
            )
    elif azure_enabled:
        report.add(
            "tool:azure-graph-entra",
            WARN,
            "skipped — set azure.check_entra_apps: true to inventory Entra app/SP credential expiry",
        )
    else:
        report.add("tool:azure-graph-entra", WARN, "skipped — azure.enabled is false")


def check_writable_out(report: DoctorReport) -> None:
    root = workspace_root()
    out = root / "out"
    try:
        out.mkdir(parents=True, exist_ok=True)
        for sub in ("raw", "scored", "report"):
            (out / sub).mkdir(exist_ok=True)
        probe = out / ".doctor_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        report.add("out:writable", OK, str(out))
    except OSError as exc:
        report.add("out:writable", FAIL, f"{out} not writable — {exc}")


def check_score_smoke(report: DoctorReport) -> None:
    try:
        from pqdisco.merge import normalize_finding
        from pqdisco.score import load_rules, score_findings

        rules = load_rules(rules_dir())
        f = normalize_finding(
            {
                "host": "doctor.local",
                "surface": "tls",
                "algorithms": ["TLSv1.3", "X25519MLKEM768"],
                "collector": "doctor",
            }
        )
        scored, _ = score_findings([f], rules)
        scored = scored[0]
        posture = scored.get("posture")
        if posture in {"pq_hybrid", "target_cnsa2"}:
            report.add("score:smoke", OK, f"posture={posture}")
        else:
            report.add("score:smoke", WARN, f"unexpected posture={posture}")
    except Exception as exc:  # noqa: BLE001
        report.add("score:smoke", FAIL, str(exc))


def check_report_shell_smoke(report: DoctorReport) -> None:
    from pqdisco.report_shell import active_theme_name

    try:
        from pqdisco.report_shell import TocItem, render_report_shell

        html = render_report_shell(
            report_title="Doctor Smoke Report",
            report_type_tag="Health Check",
            body_html="<h1 id='summary'>Summary</h1><p>ok</p>",
            profile={
                "customer": {
                    "name": "Doctor Target",
                    "prepared_by": "pqdisco doctor",
                    "confidentiality": "PROPRIETARY / CONFIDENTIAL",
                }
            },
            toc_items=[TocItem("summary", "Summary")],
        )
        if "id='summary'" in html and 'href="#summary"' in html:
            report.add("report_shell:smoke", OK, f"HTML {len(html)} bytes (theme: {active_theme_name()})")
        else:
            report.add("report_shell:smoke", FAIL, "shell missing body or table of contents")
    except Exception as exc:  # noqa: BLE001
        report.add("report_shell:smoke", FAIL, str(exc))


def check_profile(report: DoctorReport, profile_path: Path | None, profile: dict[str, Any]) -> None:
    if profile_path is None:
        report.add("profile", WARN, "no --profile provided (skipped load check)")
        return
    if not profile_path.is_file():
        report.add("profile", FAIL, f"not found: {profile_path}")
        return
    if not profile:
        report.add("profile", FAIL, f"failed to load {profile_path}")
        return
    try:
        devices = profile.get("_devices") or profile.get("devices") or []
        auth = profile.get("authorization") or {}
        confirmed = auth.get("confirmed") is True
        detail = (
            f"id={profile.get('profile_name') or (profile.get('customer') or {}).get('id')} "
            f"devices={len(devices)} tls={len(profile.get('tls_targets') or [])} "
            f"ssh={len(profile.get('ssh_targets') or [])} vendors={len(profile.get('vendors') or [])} "
            f"authorization.confirmed={confirmed}"
        )
        server_roles = {"windows_server", "linux_server"}
        missing_collection = [
            str(d.get("name") or d.get("hostname") or d.get("ip") or "?")
            for d in devices
            if isinstance(d, dict)
            and str(d.get("role") or "").lower() in server_roles
            and not str(d.get("collection") or "").strip()
        ]
        if missing_collection:
            report.add(
                "profile:devices_collection",
                WARN,
                "windows/linux server devices missing collection: "
                + ", ".join(missing_collection[:12])
                + (" …" if len(missing_collection) > 12 else "")
                + " (set local|remote_winrm|remote_ssh|skip; agent requires PQDisco Enterprise)",
            )
        agent_hosts = [
            str(d.get("name") or d.get("hostname") or d.get("ip") or d.get("host_id") or "?")
            for d in devices
            if isinstance(d, dict) and str(d.get("collection") or "").strip().lower() == "agent"
        ]
        if agent_hosts:
            report.add(
                "profile:collection_agent",
                WARN,
                "collection: agent is PQDisco Enterprise only — open-core collect/engage refuse these profiles: "
                + ", ".join(agent_hosts[:12])
                + (" …" if len(agent_hosts) > 12 else ""),
            )
        if "authorization" in profile and not confirmed:
            report.add("profile", WARN, detail + " — set authorization.confirmed: true before scans")
        else:
            report.add("profile", OK, detail)
    except Exception as exc:  # noqa: BLE001
        report.add("profile", FAIL, str(exc))


def run_doctor(profile: Path | None = None) -> DoctorReport:
    disable_cwd_exe_search()
    report = DoctorReport()
    profile_data = _load_profile_dict(profile)
    for fn in (
        check_python,
        check_platform,
        check_core_packages,
        check_layout,
        check_plugins,
        check_rules,
        check_collectors,
        check_host_tools,
        check_writable_out,
        check_score_smoke,
        check_report_shell_smoke,
    ):
        fn(report)
    check_external_tools(report, profile_data)
    check_profile(report, profile, profile_data)
    return report


def _os_hints() -> list[str]:
    family = _os_family()
    pdf = plugins.pdf_renderer() is not None
    hints = [pip_hint("dev"), "pqdisco doctor --fix"]
    if family == "windows":
        if pdf:
            hints.append("WeasyPrint: install GTK3 runtime (autofix) or see WeasyPrint Windows docs")
            hints.append("PDF fallback: pip install playwright && python -m playwright install chromium")
        hints.append("OpenSSL: winget install ShiningLight.OpenSSL.Light")
    elif family == "macos":
        if pdf:
            hints.append("WeasyPrint: brew install pango gdk-pixbuf libffi glib")
        hints.append("OpenSSL: brew install openssl")
    else:
        if pdf:
            hints.append("WeasyPrint: sudo apt install libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 (or dnf/pacman)")
        hints.append("OpenSSL: sudo apt/dnf install openssl")
    hints.append(f"Place OS-matched acdi in {third_party_dir() / 'bin'} or set ACDI_PATH")
    hints.append("Set authorization.confirmed: true in customer profile when authorized")
    return hints


def format_report(report: DoctorReport) -> str:
    icons = {OK: "[OK]  ", WARN: "[WARN]", FAIL: "[FAIL]"}
    lines = [
        "pqdisco doctor — environment health",
        f"Host OS family: {_os_family()} ({platform.system()} {platform.machine()})",
        "",
    ]
    for c in report.checks:
        icon = icons.get(c.status, "[????]")
        lines.append(f"{icon} {c.name}: {c.detail}")
    lines.append("")
    lines.append(
        f"Summary: {sum(1 for c in report.checks if c.status == OK)} ok, "
        f"{len(report.warned)} warn, {len(report.failed)} fail"
    )
    coll_ok = sum(1 for c in report.checks if c.name.startswith("collector:") and c.status == OK)
    coll_total = sum(1 for c in report.checks if c.name.startswith("collector:"))
    tool_ok = sum(1 for c in report.checks if c.name.startswith("tool:") and c.status == OK)
    tool_total = sum(1 for c in report.checks if c.name.startswith("tool:"))
    lines.append(f"Collectors ready: {coll_ok}/{coll_total}")
    lines.append(f"External tools ready: {tool_ok}/{tool_total}")
    if report.healthy:
        lines.append("Status: HEALTHY")
    else:
        lines.append("Status: UNHEALTHY — fix FAIL items before production assessments")
        lines.append("Hints:")
        for h in _os_hints():
            lines.append(f"  {h}")
    return "\n".join(lines)


def format_fix_results(results: list[FixResult]) -> str:
    lines = ["", "Auto-fix results:"]
    for r in results:
        mark = "OK" if r.ok else "FAIL"
        lines.append(f"  [{mark}] {r.name}: {r.detail}")
    return "\n".join(lines)


def doctor_exit_code(report: DoctorReport) -> int:
    return 0 if report.healthy else 1


def clear_optional_imports() -> None:
    """Drop optional packages from ``sys.modules`` so a re-run of doctor sees a fresh import."""
    for mod in list(sys.modules):
        if (
            mod == "weasyprint"
            or mod.startswith("weasyprint.")
            or mod == "sslyze"
            or mod.startswith("sslyze.")
            or mod == "paramiko"
            or mod.startswith("paramiko.")
        ):
            sys.modules.pop(mod, None)


# Public helpers for plugin doctor checks (stable API; see docs/plugin-contract.md).
discover_gtk_bin = _discover_gtk_bin
is_windows = _is_windows
prepend_path = _prepend_path
os_family = _os_family
pkg_version = _pkg_version
