"""devices[].collection unification and agent host resolution."""

from __future__ import annotations

from pqdisco.agent_ops import legacy_hosts_warning, profile_agent_hosts
from pqdisco.profile import expand_profile


def test_profile_agent_hosts_from_devices_collection_agent():
    profile = expand_profile(
        {
            "customer": {"id": "acme"},
            "devices": [
                {
                    "name": "dc01",
                    "hostname": "dc01.acme.example",
                    "ip": "192.0.2.10",
                    "role": "windows_server",
                    "collection": "agent",
                },
                {
                    "name": "fw-edge",
                    "ip": "192.0.2.1",
                    "role": "firewall",
                    "collection": "skip",
                },
            ],
        }
    )
    agents = profile_agent_hosts(profile)
    assert len(agents) == 1
    assert agents[0]["host_id"] == "dc01"
    assert agents[0].get("collection") == "agent"


def test_profile_agent_hosts_merges_legacy_hosts_deduped():
    profile = expand_profile(
        {
            "customer": {"id": "acme"},
            "hosts": [
                {
                    "host_id": "dc01",
                    "hostname": "dc01.acme.example",
                    "platform": "windows",
                    "collection": "agent",
                },
                {
                    "host_id": "legacy-only",
                    "hostname": "legacy.acme.example",
                    "collection": "agent",
                },
            ],
            "devices": [
                {
                    "name": "dc01",
                    "hostname": "dc01.acme.example",
                    "collection": "agent",
                    "role": "windows_server",
                },
            ],
        }
    )
    agents = profile_agent_hosts(profile)
    ids = sorted(h["host_id"] for h in agents)
    assert ids == ["dc01", "legacy-only"]


def test_legacy_hosts_warning_when_devices_lack_collection():
    profile = {
        "hosts": [{"host_id": "x", "collection": "agent"}],
        "devices": [{"name": "srv", "role": "linux_server", "ip": "10.0.0.1"}],
    }
    msg = legacy_hosts_warning(profile)
    assert msg is not None
    assert "legacy hosts[]" in msg

    profile_with_collection = {
        "hosts": [{"host_id": "x", "collection": "agent"}],
        "devices": [{"name": "srv", "collection": "local", "role": "linux_server"}],
    }
    assert legacy_hosts_warning(profile_with_collection) is None


def test_expand_profile_passes_collection_to_probe_targets():
    profile = expand_profile(
        {
            "customer": {"id": "acme"},
            "devices": [
                {
                    "name": "app01",
                    "ip": "192.0.2.40",
                    "hostname": "app01.acme.example",
                    "role": "linux_server",
                    "collection": "remote_ssh",
                    "via_jump": "bastion.acme.example",
                    "credential_env": "APP01_SSH_SECRET",
                    "platform": "linux",
                    "probes": {"tls": True, "ssh": True},
                }
            ],
        }
    )
    ssh = profile["ssh_targets"][0]
    assert ssh["collection"] == "remote_ssh"
    assert ssh["via_jump"] == "bastion.acme.example"
    assert ssh["credential_env"] == "APP01_SSH_SECRET"
    assert ssh["platform"] == "linux"
    assert ssh["os"] == "linux"
    tls = profile["tls_targets"][0]
    assert tls["collection"] == "remote_ssh"