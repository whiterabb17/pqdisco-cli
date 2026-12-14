from __future__ import annotations

import io
from pathlib import Path

import pytest
import yaml

from pqdisco.cli import build_parser
from pqdisco.profile_create import (
    build_profile_dict,
    create_from_args,
    device_entry_from_fields,
    interactive_fill,
    parse_device_spec,
    slugify_customer_id,
    write_profile,
    CreateProfileRequest,
)


def test_slugify_customer_id():
    assert slugify_customer_id("Acme Corp") == "Acme-Corp"
    assert slugify_customer_id("acme_corp") == "acme_corp"
    with pytest.raises(ValueError):
        slugify_customer_id("___")


def test_parse_device_spec_shorthand_ip():
    d = parse_device_spec("192.0.2.10")
    assert d["name"] == "192.0.2.10"
    assert d["ip"] == "192.0.2.10"
    assert d["probes"]["tls"] is True


def test_parse_device_spec_kv():
    d = parse_device_spec("name=fw01,host=192.0.2.1,role=firewall,tls=true,ssh=true")
    assert d["name"] == "fw01"
    assert d["ip"] == "192.0.2.1"
    assert d["role"] == "firewall"
    assert d["probes"]["ssh"] is True


def test_device_entry_allows_comma_in_name():
    d = device_entry_from_fields(name="Site A, DMZ", host="192.0.2.5", role="firewall")
    assert d["name"] == "Site A, DMZ"
    assert d["ip"] == "192.0.2.5"


def test_interactive_fill_device_with_comma_in_name():
    answers = iter(
        [
            "acme",  # id
            "Acme",  # name
            "",  # engagement default
            "",  # ticket
            "",  # notes
            "",  # exec
            "",  # tech
            "n",  # confirmed
            "y",  # add devices
            "Site A, DMZ",  # device name with comma
            "192.0.2.5",
            "firewall",
            "y",  # tls
            "n",  # ssh
            "n",  # another
        ]
    )
    req = CreateProfileRequest(customer_id="acme")
    interactive_fill(req, prompt_fn=lambda _msg: next(answers), stdout=io.StringIO())
    assert req.devices[0]["name"] == "Site A, DMZ"
    assert req.devices[0]["ip"] == "192.0.2.5"


def test_build_and_write_profile(tmp_path: Path):
    req = CreateProfileRequest(
        customer_id="acme-corp",
        name="Acme Corporation",
        ticket="CHG-1",
        devices=[parse_device_spec("name=web1,host=www.acme.example,role=web")],
    )
    data = build_profile_dict(req)
    assert data["customer"]["id"] == "acme-corp"
    assert data["authorization"]["confirmed"] is False
    assert data["devices"][0]["hostname"] == "www.acme.example"

    dest = write_profile(tmp_path, req)
    assert dest == tmp_path / "profiles" / "acme-corp.yaml"
    loaded = yaml.safe_load(dest.read_text(encoding="utf-8"))
    assert loaded["customer"]["name"] == "Acme Corporation"
    assert (tmp_path / "out" / "raw").is_dir()


def test_write_profile_refuses_overwrite(tmp_path: Path):
    req = CreateProfileRequest(customer_id="acme", name="Acme")
    write_profile(tmp_path, req)
    with pytest.raises(FileExistsError):
        write_profile(tmp_path, req)
    req.force = True
    write_profile(tmp_path, req)


def test_create_from_args_non_interactive(tmp_path: Path):
    dest = create_from_args(
        customer_id="contoso",
        name="Contoso Ltd",
        ticket="SOW-9",
        device_specs=["10.0.0.1"],
        non_interactive=True,
        root=tmp_path,
    )
    assert dest.exists()
    loaded = yaml.safe_load(dest.read_text(encoding="utf-8"))
    assert loaded["customer"]["id"] == "contoso"
    assert loaded["authorization"]["ticket"] == "SOW-9"
    assert loaded["devices"][0]["ip"] == "10.0.0.1"


def test_cli_create_non_interactive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from pqdisco.paths import WORKSPACE_ENV

    monkeypatch.delenv(WORKSPACE_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    parser = build_parser()
    args = parser.parse_args(
        [
            "create",
            "acme-engagement",
            "--name",
            "Acme Engagement",
            "--ticket",
            "CHG-42",
            "--device",
            "name=edge,host=192.0.2.1,role=firewall,ssh=true",
            "--dir",
            str(tmp_path),
            "--non-interactive",
        ]
    )
    assert args.func(args) == 0
    dest = tmp_path / "profiles" / "acme-engagement.yaml"
    assert dest.is_file()
    data = yaml.safe_load(dest.read_text(encoding="utf-8"))
    assert data["customer"]["name"] == "Acme Engagement"
    assert data["devices"][0]["name"] == "edge"
