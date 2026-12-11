"""SNMPv3 sysDescr: pysnmp v3arch asyncio / legacy backends, protocol selection, doctor check."""

from __future__ import annotations

from pqdisco.paths import collectors_dir, examples_dir, rules_dir  # noqa: E402,F401
import json
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(collectors_dir() / "vendor"))

import fingerprint_vendors as fv  # noqa: E402
from pqdisco import doctor  # noqa: E402

DESCR = "Cisco IOS XE Software, Version 17.9.4a"


def _entry(**cfg) -> dict:
    return {"name": "cisco", "host": "10.0.0.9",
            "snmp_v3": {"username": "pqdisco-ro", "auth_env": "SNMP_A", "priv_env": "SNMP_P", **cfg}}


@pytest.fixture(autouse=True)
def _keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SNMP_A", "auth-secret-123")
    monkeypatch.setenv("SNMP_P", "priv-secret-456")


def _fake_hl(calls: list, *, asyncio_api: bool, err_ind=None, consts: dict | None = None):
    hl = types.SimpleNamespace()
    for name in {**fv.SNMP_AUTH_PROTOCOLS, **fv.SNMP_PRIV_PROTOCOLS}.values():
        setattr(hl, name, name)
    for k, v in (consts or {}).items():
        setattr(hl, k, v)

    class Engine:
        def close_dispatcher(self):
            calls.append(("close",))

    hl.SnmpEngine = Engine
    hl.UsmUserData = lambda *a: calls.append(("usm", a)) or ("usm", a)
    hl.ContextData = lambda: "ctx"
    hl.ObjectIdentity = lambda oid: oid
    hl.ObjectType = lambda oi: oi
    result = (err_ind, 0, 0, [(fv._SYSDESCR_OID, DESCR)])
    if asyncio_api:
        class Udp:
            @staticmethod
            async def create(addr, timeout, retries):
                calls.append(("udp", addr))
                return "target"

        async def get_cmd(*a):
            calls.append(("get", a[-1]))
            return result

        hl.UdpTransportTarget, hl.get_cmd = Udp, get_cmd
    else:
        hl.UdpTransportTarget = lambda addr, timeout, retries: calls.append(("udp", addr)) or "target"
        hl.getCmd = lambda *a: iter([result])
    return hl


def test_defaults_sha256_aes128_and_no_secrets_in_output() -> None:
    seen: dict = {}
    out = fv._snmp_sysdescr(_entry(), backend=("fake", lambda p: seen.update(p) or DESCR))
    assert seen["auth_const"] == "usmHMAC192SHA256AuthProtocol"
    assert seen["priv_const"] == "usmAesCfb128Protocol"
    assert out["version"] == "17.9.4a" and out["backend"] == "fake"
    assert out["auth_protocol"] == "sha256" and out["priv_protocol"] == "aes128"
    blob = json.dumps(out)
    assert "auth-secret-123" not in blob and "priv-secret-456" not in blob


@pytest.mark.parametrize("auth,priv,const_a,const_p", [
    ("sha", "aes256", "usmHMACSHAAuthProtocol", "usmAesBlumenthalCfb256Protocol"),
    ("sha256", "aes256c", "usmHMAC192SHA256AuthProtocol", "usmAesCfb256Protocol"),
    ("SHA512", "AES128", "usmHMAC384SHA512AuthProtocol", "usmAesCfb128Protocol"),
])
def test_configurable_protocols(auth, priv, const_a, const_p) -> None:
    seen: dict = {}
    fv._snmp_sysdescr(_entry(auth_protocol=auth, priv_protocol=priv),
                      backend=("fake", lambda p: seen.update(p) or DESCR))
    assert (seen["auth_const"], seen["priv_const"]) == (const_a, const_p)


@pytest.mark.parametrize("cfg,needle", [
    ({"auth_protocol": "md5"}, "auth_protocol"),
    ({"priv_protocol": "des"}, "priv_protocol"),
])
def test_rejects_weak_or_unknown_protocols(cfg, needle) -> None:
    out = fv._snmp_sysdescr(_entry(**cfg), backend=("fake", lambda p: pytest.fail("must not query")))
    assert needle in out["error"]


def test_missing_pysnmp_gives_install_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fv, "snmp_backend", lambda: None)
    assert "pqdisco[snmp]" in fv._snmp_sysdescr(_entry())["error"]


def test_query_errors_are_reported() -> None:
    def boom(p):
        raise fv.SnmpQueryError("No SNMP response received before timeout")

    out = fv._snmp_sysdescr(_entry(), backend=("fake", boom))
    assert "timeout" in out["error"] and "version" not in out
    out = fv._snmp_sysdescr(_entry(), backend=("fake", lambda p: 1 / 0))
    assert out["error"] == "error:ZeroDivisionError"


def test_v3arch_asyncio_backend() -> None:
    calls: list = []
    hl = _fake_hl(calls, asyncio_api=True)
    out = fv._snmp_sysdescr(_entry(port=1161), backend=("v3arch_asyncio", lambda p: fv._snmp_get_v3arch(hl, p)))
    assert out["version"] == "17.9.4a"
    assert ("udp", ("10.0.0.9", 1161)) in calls and ("close",) in calls
    usm = next(c[1] for c in calls if c[0] == "usm")
    assert usm[0] == "pqdisco-ro" and usm[3:] == ("usmHMAC192SHA256AuthProtocol", "usmAesCfb128Protocol")


def test_v3arch_error_indication_surfaces() -> None:
    hl = _fake_hl([], asyncio_api=True, err_ind="unknownUserName")
    out = fv._snmp_sysdescr(_entry(), backend=("v3arch_asyncio", lambda p: fv._snmp_get_v3arch(hl, p)))
    assert out["error"] == "unknownUserName"


def test_legacy_backend_and_missing_protocol_constant() -> None:
    calls: list = []
    hl = _fake_hl(calls, asyncio_api=False)
    out = fv._snmp_sysdescr(_entry(), backend=("legacy_hlapi", lambda p: fv._snmp_get_legacy(hl, p)))
    assert out["version"] == "17.9.4a"
    old = _fake_hl([], asyncio_api=False, consts={"usmHMAC384SHA512AuthProtocol": None})
    out = fv._snmp_sysdescr(_entry(auth_protocol="sha512"),
                            backend=("legacy_hlapi", lambda p: fv._snmp_get_legacy(old, p)))
    assert "lacks sha512" in out["error"]


def test_backend_prefers_v3arch(monkeypatch: pytest.MonkeyPatch) -> None:
    v3 = types.ModuleType("pysnmp.hlapi.v3arch.asyncio")
    v3.get_cmd = lambda *a: None
    legacy = types.ModuleType("pysnmp.hlapi")
    legacy.getCmd = lambda *a: None
    mods = {"pysnmp": types.ModuleType("pysnmp"), "pysnmp.hlapi": legacy,
            "pysnmp.hlapi.v3arch": types.ModuleType("pysnmp.hlapi.v3arch"), "pysnmp.hlapi.v3arch.asyncio": v3}
    mods["pysnmp"].hlapi = legacy
    legacy.v3arch = mods["pysnmp.hlapi.v3arch"]
    mods["pysnmp.hlapi.v3arch"].asyncio = v3
    for k, v in mods.items():
        monkeypatch.setitem(sys.modules, k, v)
    assert fv.snmp_backend()[0] == "v3arch_asyncio"
    assert doctor._snmp_api() == "v3arch_asyncio"
    monkeypatch.delattr(v3, "get_cmd")
    assert fv.snmp_backend()[0] == "legacy_hlapi"


def test_doctor_snmp_check(monkeypatch: pytest.MonkeyPatch) -> None:
    report = doctor.DoctorReport()
    doctor._check_snmp(report, {"devices": [{"name": "fw1"}]})
    assert not [c for c in report.checks if c.name == "tool:pysnmp"]

    monkeypatch.setattr(doctor, "_snmp_api", lambda: None)
    report = doctor.DoctorReport()
    doctor._check_snmp(report, {"devices": [{"name": "fw1", "snmp_v3": {"username": "ro"}}]})
    check = next(c for c in report.checks if c.name == "tool:pysnmp")
    assert check.status == doctor.WARN and "fw1" in check.detail and "[snmp]" in check.detail

    monkeypatch.setattr(doctor, "_snmp_api", lambda: "v3arch_asyncio")
    report = doctor.DoctorReport()
    doctor._check_snmp(report, {"vendors": [{"name": "cisco", "snmp_v3": {"username": "ro"}}]})
    assert next(c for c in report.checks if c.name == "tool:pysnmp").status == doctor.OK
