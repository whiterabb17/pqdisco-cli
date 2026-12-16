from __future__ import annotations

import os
import sys

from pqdisco.paths import collectors_dir

sys.path.insert(0, str(collectors_dir() / "vendor"))

from adapters import fortios as fortios_mod  # noqa: E402
from adapters.fortios import fortios_ipsec_phase1, fortios_system_global  # noqa: E402


def test_fortios_phase1_strips_psk_material(monkeypatch):
    def req(entry, method, port, path, headers, body=None):  # noqa: ARG001
        return {
            "ok": True,
            "status": 200,
            "json": {
                "results": [
                    {
                        "name": "to-hq",
                        "ike-version": "2",
                        "proposal": "aes256-sha384",
                        "dhgrp": "21",
                        "psksecret": "SUPERSECRET",
                        "authmethod": "psk",
                    }
                ]
            },
        }

    original = fortios_mod.json_body

    def jb(res):
        return res.get("json") or original(res)

    monkeypatch.setattr(fortios_mod, "json_body", jb)
    monkeypatch.setenv("FORTI_TOKEN", "tok")
    out = fortios_ipsec_phase1({"credential_env": "FORTI_TOKEN", "host": "192.0.2.1"}, request=req)
    assert out["tunnels"]
    assert out["tunnels"][0]["has_psk"] is True
    assert "SUPERSECRET" not in str(out)


def test_fortios_global_fields(monkeypatch):
    def req(entry, method, port, path, headers, body=None):  # noqa: ARG001
        return {
            "ok": True,
            "status": 200,
            "json": {
                "results": {
                    "strong-crypto": "enable",
                    "admin-https-ssl-versions": "tlsv1-3",
                    "ssh-kex-algo": "diffie-hellman-group16-sha512",
                }
            },
        }

    monkeypatch.setattr(fortios_mod, "json_body", lambda res: res.get("json"))
    monkeypatch.setenv("FORTI_TOKEN", "tok")
    out = fortios_system_global({"credential_env": "FORTI_TOKEN", "host": "192.0.2.1"}, request=req)
    assert out["strong_crypto"] == "enable"
    assert "tlsv1-3" in str(out["admin_https_ssl_versions"])
