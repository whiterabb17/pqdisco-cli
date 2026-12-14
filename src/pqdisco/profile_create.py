"""Create customer profile YAML files (interactive CLI or non-interactive flags/API)."""

from __future__ import annotations

import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from pqdisco.fsutil import atomic_write_yaml, path_lock
from pqdisco.paths import WORKSPACE_ENV, examples_dir
from pqdisco.run_manifest import sanitize_path_id

DEFAULT_ENGAGEMENT = "PQC / CNSA readiness assessment"

_DEVICE_KV = re.compile(r"^(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>.*)$")


@dataclass
class CreateProfileRequest:
    """Inputs for building a new customer profile."""

    customer_id: str
    name: str | None = None
    engagement: str = DEFAULT_ENGAGEMENT
    ticket: str = ""
    notes: str = ""
    confirmed: bool = False
    contact_executive: str = ""
    contact_technical: str = ""
    devices: list[dict[str, Any]] = field(default_factory=list)
    force: bool = False


def slugify_customer_id(value: str) -> str:
    """Turn a display label into a path-safe customer id."""
    raw = (value or "").strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", raw)
    while "__" in cleaned:
        cleaned = cleaned.replace("__", "-")
    cleaned = cleaned.strip("-._")
    if not cleaned:
        raise ValueError("customer id is empty after slugify")
    return sanitize_path_id(cleaned, field="customer_id")


def device_entry_from_fields(
    *,
    name: str,
    host: str = "",
    ip: str = "",
    hostname: str = "",
    role: str = "other",
    criticality: str = "medium",
    data_longevity: str = "medium",
    tls: bool = True,
    tls_port: int = 443,
    ssh: bool = False,
    ssh_port: int = 22,
    vendor: str = "",
    product: str = "",
    version: str = "",
    notes: str = "",
) -> dict[str, Any]:
    """Build a devices[] entry from discrete fields (safe for interactive input)."""
    name = (name or "").strip()
    host = (host or "").strip()
    ip = (ip or "").strip()
    hostname = (hostname or "").strip()
    if not name:
        raise ValueError("device name is required")

    entry: dict[str, Any] = {
        "name": name,
        "role": (role or "other").strip() or "other",
        "criticality": (criticality or "medium").strip() or "medium",
        "data_longevity": (data_longevity or "medium").strip() or "medium",
        "probes": {
            "tls": bool(tls),
            "tls_port": int(tls_port),
            "ssh": bool(ssh),
            "ssh_port": int(ssh_port),
        },
    }
    if ip:
        entry["ip"] = ip
    elif host and _looks_like_ip(host):
        entry["ip"] = host
    if hostname:
        entry["hostname"] = hostname
    elif host and not _looks_like_ip(host):
        entry["hostname"] = host
    if vendor.strip():
        entry["vendor"] = vendor.strip()
    if product.strip():
        entry["product"] = product.strip()
    if version.strip():
        entry["version"] = version.strip()
    if notes.strip():
        entry["notes"] = notes.strip()
    return entry


def parse_device_spec(spec: str) -> dict[str, Any]:
    """Parse ``--device`` KEY=VALUE,... into a devices[] entry.

    Recognized keys: name, host, ip, hostname, role, vendor, product, version,
    criticality, data_longevity, tls, tls_port, ssh, ssh_port, notes.
    ``host`` maps to ``ip`` when it looks like an address, else ``hostname``.
    """
    text = (spec or "").strip()
    if not text:
        raise ValueError("empty --device spec")

    parts = [p.strip() for p in text.split(",") if p.strip()]
    # Shorthand: host-or-name only
    if len(parts) == 1 and "=" not in parts[0]:
        host = parts[0]
        return device_entry_from_fields(name=host, host=host)

    kv: dict[str, str] = {}
    for part in parts:
        m = _DEVICE_KV.match(part)
        if not m:
            raise ValueError(f"invalid --device fragment {part!r} (expected key=value)")
        kv[m.group("key").lower()] = m.group("value").strip()

    host = kv.get("host") or kv.get("ip") or kv.get("hostname") or ""
    name = kv.get("name") or host
    if not name:
        raise ValueError("--device requires name= or host=/ip=/hostname=")

    return device_entry_from_fields(
        name=name,
        host=host,
        ip=kv.get("ip") or "",
        hostname=kv.get("hostname") or "",
        role=kv.get("role") or "other",
        criticality=kv.get("criticality") or "medium",
        data_longevity=kv.get("data_longevity") or "medium",
        tls=_as_bool(kv.get("tls"), default=True),
        tls_port=int(kv.get("tls_port") or 443),
        ssh=_as_bool(kv.get("ssh"), default=False),
        ssh_port=int(kv.get("ssh_port") or 22),
        vendor=kv.get("vendor") or "",
        product=kv.get("product") or "",
        version=kv.get("version") or "",
        notes=kv.get("notes") or "",
    )


def build_profile_dict(req: CreateProfileRequest) -> dict[str, Any]:
    """Build the YAML-serializable profile dict (same shape as Enterprise create API)."""
    cid = sanitize_path_id(req.customer_id.strip(), field="customer_id")
    display = (req.name or "").strip() or cid
    customer: dict[str, Any] = {
        "id": cid,
        "name": display,
        "engagement": (req.engagement or DEFAULT_ENGAGEMENT).strip() or DEFAULT_ENGAGEMENT,
    }
    if req.contact_executive.strip():
        customer["contact_executive"] = req.contact_executive.strip()
    if req.contact_technical.strip():
        customer["contact_technical"] = req.contact_technical.strip()

    return {
        "customer": customer,
        "authorization": {
            "confirmed": bool(req.confirmed),
            "ticket": (req.ticket or "").strip(),
            "notes": (req.notes or "").strip(),
        },
        "devices": list(req.devices),
        "azure": {"enabled": False},
        "tools": {},
        "reporting": {"output_dir": "out"},
    }


def ensure_workspace(root: Path, *, copy_examples: bool = True) -> Path:
    """Create profiles/ and out/ scaffolding (idempotent). Returns root."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    profiles = root / "profiles"
    profiles.mkdir(exist_ok=True)
    if copy_examples:
        examples = examples_dir()
        targets_src = examples / "targets.example.yaml"
        targets_dest = root / "targets.yaml"
        if targets_src.exists() and not targets_dest.exists():
            shutil.copy(targets_src, targets_dest)
        for name in ("customer_profile.example.yaml", "acme-corp.example.yaml"):
            src = examples / name
            dest = profiles / name
            if src.exists() and not dest.exists():
                shutil.copy(src, dest)
    out = root / "out"
    for sub in ("raw", "scored", "report", "runs", "jobs"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    return root


def profile_dest(root: Path, customer_id: str) -> Path:
    cid = sanitize_path_id(customer_id, field="customer_id")
    return Path(root) / "profiles" / f"{cid}.yaml"


def write_profile(
    root: Path,
    req: CreateProfileRequest,
    *,
    ensure: bool = True,
) -> Path:
    """Write ``profiles/<id>.yaml``. Raises FileExistsError unless ``req.force``."""
    if ensure:
        ensure_workspace(root)
    dest = profile_dest(root, req.customer_id)
    data = build_profile_dict(req)
    with path_lock(dest):
        if dest.exists() and not req.force:
            raise FileExistsError(f"Profile already exists: {dest}")
        atomic_write_yaml(dest, data)
    return dest


def interactive_fill(
    req: CreateProfileRequest,
    *,
    stdin: Any = None,
    stdout: Any = None,
    prompt_fn: Callable[[str], str] | None = None,
) -> CreateProfileRequest:
    """Prompt on a TTY to fill missing create fields. Mutates and returns ``req``."""
    out = stdout or sys.stdout
    ask = prompt_fn or (lambda msg: input(msg))

    def _ask(label: str, default: str = "") -> str:
        suffix = f" [{default}]" if default else ""
        try:
            raw = ask(f"{label}{suffix}: ")
        except EOFError:
            return default
        text = (raw or "").strip()
        return text if text else default

    def _yes(label: str, *, default: bool = False) -> bool:
        hint = "Y/n" if default else "y/N"
        ans = _ask(f"{label} [{hint}]", "y" if default else "n").lower()
        if not ans:
            return default
        return ans in {"y", "yes", "true", "1"}

    out.write("\nConfigure customer profile (Enter keeps the default).\n")
    req.customer_id = slugify_customer_id(_ask("Customer id", req.customer_id) or req.customer_id)
    req.name = _ask("Display name", req.name or req.customer_id)
    req.engagement = _ask("Engagement", req.engagement or DEFAULT_ENGAGEMENT)
    req.ticket = _ask("Authorization ticket (SoW / change record)", req.ticket)
    req.notes = _ask("Authorization notes", req.notes)
    req.contact_executive = _ask("Executive contact (email)", req.contact_executive)
    req.contact_technical = _ask("Technical contact (email)", req.contact_technical)
    if not req.confirmed:
        req.confirmed = _yes(
            "Mark authorization.confirmed=true now? (only after written auth)",
            default=False,
        )

    if not req.devices and _yes("Add devices now?", default=True):
        while True:
            name = _ask("  Device name")
            if not name:
                out.write("  (skipped — empty name)\n")
                break
            host = _ask("  Host or IP", name)
            role = _ask("  Role (firewall|vpn|windows_server|linux_server|web|…)", "other")
            tls = _yes("  Probe TLS?", default=True)
            ssh = _yes("  Probe SSH?", default=False)
            # Build the dict directly — never CSV-round-trip (names/hosts may contain commas).
            req.devices.append(
                device_entry_from_fields(name=name, host=host, role=role, tls=tls, ssh=ssh)
            )
            if not _yes("Add another device?", default=False):
                break

    return req


def create_from_args(
    *,
    customer_id: str,
    name: str | None = None,
    engagement: str | None = None,
    ticket: str | None = None,
    notes: str | None = None,
    confirmed: bool = False,
    contact_executive: str | None = None,
    contact_technical: str | None = None,
    device_specs: Sequence[str] | None = None,
    force: bool = False,
    non_interactive: bool = False,
    interactive: bool | None = None,
    root: Path | None = None,
    init_workspace: bool = True,
) -> Path:
    """High-level create used by the CLI (and reusable by wrappers)."""
    import os

    cid = slugify_customer_id(customer_id)
    devices = [parse_device_spec(s) for s in (device_specs or [])]
    req = CreateProfileRequest(
        customer_id=cid,
        name=name,
        engagement=engagement or DEFAULT_ENGAGEMENT,
        ticket=ticket or "",
        notes=notes or "",
        confirmed=confirmed,
        contact_executive=contact_executive or "",
        contact_technical=contact_technical or "",
        devices=devices,
        force=force,
    )

    want_interactive = interactive
    if want_interactive is None:
        want_interactive = (not non_interactive) and sys.stdin.isatty()

    if non_interactive and want_interactive:
        raise ValueError("cannot combine --non-interactive with interactive prompts")

    if want_interactive:
        interactive_fill(req)
    elif not (req.name or "").strip():
        req.name = cid

    env_home = os.environ.get(WORKSPACE_ENV, "").strip()
    workspace = Path(root) if root is not None else (Path(env_home).expanduser() if env_home else Path.cwd())
    return write_profile(workspace, req, ensure=init_workspace)


def _looks_like_ip(value: str) -> bool:
    # IPv4 quick check; hostnames fall through to hostname=
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def _as_bool(value: str | None, *, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def request_from_mapping(data: Mapping[str, Any]) -> CreateProfileRequest:
    """Build a request from a loose mapping (API / UI body helpers)."""
    cust = data.get("customer") or {}
    auth = data.get("authorization") or {}
    cid = str(cust.get("id") or data.get("id") or "").strip()
    if not cid:
        raise ValueError("customer.id is required")
    devices = data.get("devices")
    if not isinstance(devices, list):
        devices = []
    return CreateProfileRequest(
        customer_id=slugify_customer_id(cid),
        name=str(cust.get("name") or data.get("name") or cid),
        engagement=str(cust.get("engagement") or DEFAULT_ENGAGEMENT),
        ticket=str(auth.get("ticket") or ""),
        notes=str(auth.get("notes") or ""),
        confirmed=bool(auth.get("confirmed")),
        contact_executive=str(cust.get("contact_executive") or ""),
        contact_technical=str(cust.get("contact_technical") or ""),
        devices=[d for d in devices if isinstance(d, dict)],
        force=bool(data.get("force")),
    )
