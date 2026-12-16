"""Read-only authenticated appliance API adapters.

Each adapter is ``fn(entry, request=None) -> dict`` and may return:

- ``version`` / ``model`` / ``build``: the profiled device's own software version
- ``manager_version``: version of a management plane (FMC, cloud console) when that is not the device
- ``devices``: fleet members reported by a manager, each ``{name, host, product, model, version}``
- ``algorithms``: extra scoring tokens (IKE / SSH algorithms read from config)
- ``session``: ``{"revoked": bool}`` for token-based APIs
- ``error``: evidence-safe failure reason

Adapters never return tokens, passwords or raw response bodies.
"""

from __future__ import annotations

from typing import Any, Callable

from .acronis_cloud import acronis_status
from .cisco_asa import asa_status
from .cisco_fmc import fmc_status
from .cisco_restconf import restconf_status
from .fortios import fortios_depth, fortios_status
from .sfos import sfos_depth, sfos_status
from .transport import VERIFICATION_NOTE
from .unifi import unifi_local_wireguard, unifi_status

Adapter = Callable[..., dict[str, Any]]


def _want_depth(entry: dict[str, Any]) -> bool:
    if entry.get("appliance_depth"):
        return True
    probes = entry.get("probes")
    return isinstance(probes, str) and probes.strip().lower() == "deep"


def _fortios_adapter(entry: dict[str, Any], request=None) -> dict[str, Any]:
    if _want_depth(entry):
        return fortios_depth(entry, request)
    return fortios_status(entry, request)


def _sfos_adapter(entry: dict[str, Any], request=None) -> dict[str, Any]:
    if _want_depth(entry):
        return sfos_depth(entry, request)
    return sfos_status(entry, request)


def _unifi_adapter(entry: dict[str, Any], request=None) -> dict[str, Any]:
    base = unifi_status(entry, request)
    if entry.get("local_session") or entry.get("appliance_depth"):
        base["local_wireguard"] = unifi_local_wireguard(entry, request)
    return base


ADAPTERS: dict[str, Adapter] = {
    "fortios": _fortios_adapter,
    "sfos": _sfos_adapter,
    "cisco_fmc": fmc_status,
    "cisco_asa": asa_status,
    "cisco_restconf": restconf_status,
    "acronis_cloud": acronis_status,
    "unifi": _unifi_adapter,
}

_VENDOR_ALIASES = {"fortigate": "fortinet", "ubiquiti": "unifi"}
_CISCO_FLAVORS = {"fmc": "cisco_fmc", "asa": "cisco_asa", "restconf": "cisco_restconf"}
_CISCO_PRODUCTS = {
    "fmc": "cisco_fmc", "ftd": "cisco_fmc", "firepower": "cisco_fmc",
    "asa": "cisco_asa",
    "ios-xe": "cisco_restconf", "iosxe": "cisco_restconf", "ios xe": "cisco_restconf",
}


def adapter_id(entry: dict[str, Any]) -> str | None:
    """Registry key for a vendor row (``api_flavor`` overrides product inference), or None."""
    name = str(entry.get("name") or "").lower()
    name = _VENDOR_ALIASES.get(name, name)
    flavor = str(entry.get("api_flavor") or "").strip().lower()
    product = str(entry.get("product") or "").strip().lower()
    if name == "fortinet":
        key = "fortios"
    elif name == "sophos":
        key = "sfos"
    elif name == "cisco":
        key = _CISCO_FLAVORS.get(flavor) or _CISCO_PRODUCTS.get(product)
    elif name == "acronis":
        key = "acronis_cloud"
    elif name == "unifi":
        key = "unifi"
    else:
        key = None
    return key if key in ADAPTERS else None


__all__ = ["ADAPTERS", "Adapter", "VERIFICATION_NOTE", "adapter_id"]
