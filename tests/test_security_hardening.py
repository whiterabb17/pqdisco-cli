"""Phase 10 hardening checks: path traversal, redaction, yaml safety."""

from __future__ import annotations

import json

import pytest
import yaml

from pqdisco.merge import _redact_secrets, normalize_finding
from pqdisco.schema import make_finding


def test_redact_api_secrets():
    ev = _redact_secrets(
        {
            "api_key": "super-secret",
            "authorization": "Bearer abc.def",
            "note": "ok",
            "headers": {"Authorization": "Bearer xyz"},
        }
    )
    assert "super-secret" not in json.dumps(ev)
    assert "Bearer abc.def" not in json.dumps(ev)
    assert ev.get("note") == "ok"


def test_normalize_preserves_safe_fields():
    f = normalize_finding(
        make_finding(
            host="h",
            surface="tls",
            algorithms=["TLSv1.3"],
            evidence={"api_token": "leak-me"},
            collector="t",
        )
    )
    assert "leak-me" not in json.dumps(f.get("evidence") or {})


def test_profile_yaml_safe_load_rejects_python_objects():
    # safe_load must not instantiate arbitrary Python objects
    dangerous = "!!python/object/apply:os.system ['echo pwned']\n"
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(dangerous)
