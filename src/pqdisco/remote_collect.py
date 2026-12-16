"""Remote host inventory via WinRM and SSH (optional pywinrm / paramiko)."""

from __future__ import annotations

import base64
import os
import shlex
import sys
import uuid
from pathlib import Path
from typing import Any

from pqdisco.paths import collectors_dir
from pqdisco.run_collectors import _sanitize_collector_output
from pqdisco.run_manifest import coerce_path_id, host_scoped_raw_name, sanitize_path_id
from pqdisco.schema import dumps_jsonl, make_finding

# Shared SSH local-forward used by TLS probes and WinRM-over-bastion.
_net_dir = str(collectors_dir() / "network")
if _net_dir not in sys.path:
    sys.path.insert(0, _net_dir)
from tls_ssh_probe import jump_host_label, jump_local_forward  # noqa: E402

REMOTE_COLLECTOR_WINRM = "remote.winrm"
REMOTE_COLLECTOR_SSH = "remote.ssh"

def _devices_for_remote(profile: dict[str, Any]) -> list[dict[str, Any]]:
    devices = profile.get("_devices") or profile.get("devices") or []
    out: list[dict[str, Any]] = []
    for d in devices:
        if not isinstance(d, dict):
            continue
        mode = str(d.get("collection") or "").strip().lower()
        if mode in {"remote_winrm", "remote_ssh"}:
            out.append(d)
    return out


def _device_host_id(device: dict[str, Any]) -> str:
    for key in ("name", "host_id", "hostname"):
        val = str(device.get(key) or "").strip()
        if val:
            if key == "hostname" and "." in val:
                val = val.split(".")[0]
            return coerce_path_id(val, field="host_id", default="unknown")
    ip = str(device.get("ip") or "").strip()
    if ip:
        return coerce_path_id(ip, field="host_id", default="unknown")
    return "unknown"


def _device_connect_host(device: dict[str, Any]) -> str:
    return str(device.get("ip") or device.get("hostname") or device.get("name") or "").strip()


def _customer_id(profile: dict[str, Any]) -> str:
    raw = str((profile.get("customer") or {}).get("id") or profile.get("profile_name") or "").strip()
    if not raw:
        return "customer"
    return coerce_path_id(raw, field="customer_id", default="customer")


def _env_secret(env_name: str) -> str:
    if not env_name:
        return ""
    return (os.environ.get(env_name) or "").strip()


def _winrm_auth(device: dict[str, Any]) -> tuple[str, str] | None:
    user = str(device.get("username") or os.environ.get("WINRM_USER") or "").strip()
    cred_env = str(device.get("credential_env") or "").strip()
    password = _env_secret(cred_env) if cred_env else (os.environ.get("WINRM_PASSWORD") or "").strip()
    if user and password:
        return user, password
    return None


def _ssh_auth(device: dict[str, Any]) -> dict[str, Any]:
    user = str(device.get("username") or os.environ.get("SSH_USER") or "").strip()
    cred_env = str(device.get("credential_env") or "").strip()
    password = _env_secret(cred_env) if cred_env else (os.environ.get("SSH_PASSWORD") or "").strip()
    key_path = (os.environ.get("SSH_KEY_PATH") or "").strip()
    return {"username": user, "password": password, "key_path": key_path}


def _truthy_via_jump(value: Any) -> bool:
    if value is True:
        return True
    if value is False or value is None:
        return False
    if isinstance(value, str):
        s = value.strip().lower()
        return bool(s) and s not in {"0", "false", "no", "off"}
    return bool(value)


def _normalize_jump_raw(raw: Any) -> dict[str, Any] | None:
    if not raw:
        return None
    if isinstance(raw, str):
        s = raw.strip()
        if not s or s.lower() in {"1", "true", "yes", "on"}:
            return None
        host, _, port_s = s.partition(":")
        host = host.strip()
        if not host:
            return None
        return {"host": host, "port": int(port_s or 22)}
    if isinstance(raw, dict):
        host = str(raw.get("host") or "").strip()
        if not host:
            return None
        out: dict[str, Any] = {"host": host, "port": int(raw.get("port") or 22)}
        if raw.get("user"):
            out["user"] = str(raw["user"])
        return out
    return None


def device_wants_jump(device: dict[str, Any], profile: dict[str, Any]) -> bool:
    """Match tls_ssh_probe.target_via_jump: device, device.probes, or profile.probes."""
    if _truthy_via_jump(device.get("via_jump")):
        return True
    dprobes = device.get("probes") if isinstance(device.get("probes"), dict) else {}
    if _truthy_via_jump(dprobes.get("via_jump")):
        return True
    probes = profile.get("probes") or {}
    return _truthy_via_jump(probes.get("via_jump"))


def resolve_jump_for_device(
    device: dict[str, Any],
    profile: dict[str, Any],
) -> dict[str, Any] | None:
    """Profile probes.jump_host wins; else device / probes.via_jump hostname hint."""
    if not device_wants_jump(device, profile):
        return None
    probes = profile.get("probes") or {}
    base = _normalize_jump_raw(probes.get("jump_host") or profile.get("ssh_jump_host"))
    if base:
        return base
    dprobes = device.get("probes") if isinstance(device.get("probes"), dict) else {}
    for raw in (device.get("via_jump"), dprobes.get("via_jump"), probes.get("via_jump")):
        resolved = _normalize_jump_raw(raw)
        if resolved:
            return resolved
    return None



def _write_collector_error(
    out_raw: Path,
    *,
    prefix: str,
    customer_id: str,
    host_id: str,
    connect_host: str,
    collector: str,
    reason: str,
    evidence: dict[str, Any] | None = None,
) -> Path:
    out_raw.mkdir(parents=True, exist_ok=True)
    name = host_scoped_raw_name(prefix, customer_id, host_id)
    out_file = out_raw / name
    ev = {"error": reason, **(evidence or {})}
    out_file.write_text(
        dumps_jsonl(
            [
                make_finding(
                    host=connect_host or host_id,
                    host_id=host_id,
                    surface="host",
                    algorithms=["collector_error"],
                    evidence=ev,
                    collector=collector,
                    customer_id=customer_id,
                )
            ]
        ),
        encoding="utf-8",
    )
    return out_file


def _merge_jsonl_text(chunks: list[str]) -> str:
    lines: list[str] = []
    for chunk in chunks:
        for line in (chunk or "").splitlines():
            line = line.strip()
            if line:
                lines.append(line)
    return "\n".join(lines) + ("\n" if lines else "")


def _run_winrm_scripts(
    *,
    session: Any,
    host_id: str,
    connect_host: str,
    customer_id: str,
    winrm_extra_evidence: dict[str, Any],
) -> list[str]:
    remote_out = f"$env:TEMP\\pqdisco_{host_id}_{uuid.uuid4().hex[:8]}.jsonl"
    chunks: list[str] = []
    scripts = [
        collectors_dir() / "windows" / "Collect-HostCrypto.ps1",
        collectors_dir() / "windows" / "Collect-EnterpriseSurfaces.ps1",
    ]
    # customer_id already sanitized via sanitize_path_id — safe for quoted PS args
    safe_customer = customer_id.replace("'", "")
    for ps1 in scripts:
        if not ps1.is_file():
            continue
        body_b64 = base64.b64encode(ps1.read_bytes()).decode("ascii")
        ps_cmd = (
            f"$p='{remote_out}'; "
            f"$b=[Convert]::FromBase64String('{body_b64}'); "
            f"$t=Join-Path $env:TEMP ('pqdisco_' + [guid]::NewGuid().ToString('n') + '.ps1'); "
            f"try {{ "
            f"[IO.File]::WriteAllBytes($t,$b); "
            f"& powershell -NoProfile -ExecutionPolicy Bypass -File $t -OutputPath $p "
            f"-CustomerId '{safe_customer}'; "
            f"if (Test-Path $p) {{ Get-Content -Path $p -Raw }} "
            f"}} finally {{ "
            f"Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue; "
            f"Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue "
            f"}}"
        )
        try:
            result = session.run_ps(ps_cmd)
        except Exception as exc:  # noqa: BLE001
            err_finding = make_finding(
                host=connect_host or host_id,
                host_id=host_id,
                surface="host",
                algorithms=["collector_error"],
                evidence={
                    "error": "winrm_collector_exception",
                    "stderr": _sanitize_collector_output(str(exc), limit=1500),
                    "script": ps1.name,
                    **winrm_extra_evidence,
                },
                collector=REMOTE_COLLECTOR_WINRM,
                customer_id=customer_id,
            )
            chunks.append(dumps_jsonl([err_finding]))
            continue
        if result.status_code == 0 and result.std_out:
            chunks.append(result.std_out.decode("utf-8", errors="replace"))
        elif result.status_code != 0:
            stderr = _sanitize_collector_output(
                (result.std_err or b"").decode("utf-8", errors="replace"),
                limit=1500,
            )
            # Keep prior successful script output; append an error finding for this script.
            err_finding = make_finding(
                host=connect_host or host_id,
                host_id=host_id,
                surface="host",
                algorithms=["collector_error"],
                evidence={
                    "error": "winrm_collector_failed",
                    "exit_code": result.status_code,
                    "stderr": stderr,
                    "script": ps1.name,
                    **winrm_extra_evidence,
                },
                collector=REMOTE_COLLECTOR_WINRM,
                customer_id=customer_id,
            )
            chunks.append(dumps_jsonl([err_finding]))
    return chunks


def _collect_winrm_device(
    device: dict[str, Any],
    profile: dict[str, Any],
    out_raw: Path,
    customer_id: str,
) -> Path:
    host_id = _device_host_id(device)
    connect_host = _device_connect_host(device)
    prefix = "windows_host"
    auth = _winrm_auth(device)
    if not auth:
        return _write_collector_error(
            out_raw,
            prefix=prefix,
            customer_id=customer_id,
            host_id=host_id,
            connect_host=connect_host,
            collector=REMOTE_COLLECTOR_WINRM,
            reason="missing_winrm_credentials",
            evidence={"hint": "set WINRM_USER/WINRM_PASSWORD or devices[].username + credential_env"},
        )
    try:
        import winrm  # type: ignore
    except ImportError:
        return _write_collector_error(
            out_raw,
            prefix=prefix,
            customer_id=customer_id,
            host_id=host_id,
            connect_host=connect_host,
            collector=REMOTE_COLLECTOR_WINRM,
            reason="missing_winrm",
            evidence={"missing_winrm": True, "install": "pip install pywinrm"},
        )

    user, password = auth
    wants_jump = device_wants_jump(device, profile)
    jump = resolve_jump_for_device(device, profile) if wants_jump else None
    if wants_jump and not jump:
        return _write_collector_error(
            out_raw,
            prefix=prefix,
            customer_id=customer_id,
            host_id=host_id,
            connect_host=connect_host,
            collector=REMOTE_COLLECTOR_WINRM,
            reason="missing_jump_host",
            evidence={
                "hint": "set probes.jump_host or via_jump: bastion.example when via_jump is enabled",
            },
        )

    # Prefer HTTPS WinRM when devices[].winrm_use_https / WINRM_USE_HTTPS is set.
    use_https = bool(device.get("winrm_use_https")) or (
        (os.environ.get("WINRM_USE_HTTPS") or "").strip().lower() in {"1", "true", "yes"}
    )
    remote_port = 5986 if use_https else 5985
    scheme = "https" if use_https else "http"
    winrm_extra_evidence: dict[str, Any] = {}

    def _session_and_run(endpoint: str, session_kwargs: dict[str, Any] | None = None) -> list[str]:
        kw = {"auth": (user, password), "transport": "ntlm", **(session_kwargs or {})}
        session = winrm.Session(endpoint, **kw)
        return _run_winrm_scripts(
            session=session,
            host_id=host_id,
            connect_host=connect_host,
            customer_id=customer_id,
            winrm_extra_evidence=winrm_extra_evidence,
        )

    chunks: list[str] = []
    if jump:
        # Bastion SSH auth (not WinRM device.username): jump.user, then SSH_* env.
        jump_user = (
            str(jump.get("user") or "").strip()
            or (os.environ.get("SSH_USER") or "").strip()
            or None
        )
        jump_key = (os.environ.get("SSH_KEY_PATH") or "").strip() or None
        jump_password = (os.environ.get("SSH_PASSWORD") or "").strip() or None
        forward_cm = jump_local_forward(
            jump,
            connect_host,
            remote_port,
            username=jump_user,
            password=jump_password,
            key_path=jump_key,
        )
        try:
            local_host, local_port = forward_cm.__enter__()
        except Exception as exc:  # noqa: BLE001
            return _write_collector_error(
                out_raw,
                prefix=prefix,
                customer_id=customer_id,
                host_id=host_id,
                connect_host=connect_host,
                collector=REMOTE_COLLECTOR_WINRM,
                reason="winrm_jump_tunnel_failed",
                evidence={
                    "stderr": _sanitize_collector_output(str(exc), limit=1500),
                    "jump_host": jump_host_label(jump),
                    "winrm_target_port": remote_port,
                },
            )
        try:
            winrm_extra_evidence = {
                "winrm_via_ssh_tunnel": True,
                "winrm_local_port": local_port,
                "winrm_target_port": remote_port,
            }
            label = jump_host_label(jump)
            if label:
                winrm_extra_evidence["jump_host"] = label
            endpoint = f"{scheme}://{local_host}:{local_port}/wsman"
            session_kwargs: dict[str, Any] = {}
            if use_https:
                session_kwargs["server_cert_validation"] = "ignore"
            chunks = _session_and_run(endpoint, session_kwargs)
        finally:
            forward_cm.__exit__(None, None, None)
    else:
        endpoint = f"{scheme}://{connect_host}:{remote_port}/wsman"
        chunks = _session_and_run(endpoint)

    out_raw.mkdir(parents=True, exist_ok=True)
    out_file = out_raw / host_scoped_raw_name(prefix, customer_id, host_id)
    merged = _merge_jsonl_text(chunks)
    if not merged.strip():
        return _write_collector_error(
            out_raw,
            prefix=prefix,
            customer_id=customer_id,
            host_id=host_id,
            connect_host=connect_host,
            collector=REMOTE_COLLECTOR_WINRM,
            reason="winrm_empty_output",
            evidence=dict(winrm_extra_evidence) if winrm_extra_evidence else None,
        )
    if winrm_extra_evidence:
        note = make_finding(
            host=connect_host or host_id,
            surface="host",
            algorithms=["remote_winrm_tunnel"],
            collector=REMOTE_COLLECTOR_WINRM,
            customer_id=customer_id,
            evidence=dict(winrm_extra_evidence),
        )
        merged = dumps_jsonl([note]) + (("\n" + merged) if merged.strip() else "")
    out_file.write_text(merged, encoding="utf-8")
    return out_file


def _collect_ssh_device(
    device: dict[str, Any],
    profile: dict[str, Any],
    out_raw: Path,
    customer_id: str,
) -> Path:
    host_id = _device_host_id(device)
    connect_host = _device_connect_host(device)
    prefix = "unix_host"
    auth = _ssh_auth(device)
    if not auth["username"] or (not auth["password"] and not auth["key_path"]):
        return _write_collector_error(
            out_raw,
            prefix=prefix,
            customer_id=customer_id,
            host_id=host_id,
            connect_host=connect_host,
            collector=REMOTE_COLLECTOR_SSH,
            reason="missing_ssh_credentials",
            evidence={"hint": "set SSH_USER and SSH_KEY_PATH or SSH_PASSWORD / credential_env"},
        )
    try:
        import paramiko  # type: ignore
    except ImportError:
        return _write_collector_error(
            out_raw,
            prefix=prefix,
            customer_id=customer_id,
            host_id=host_id,
            connect_host=connect_host,
            collector=REMOTE_COLLECTOR_SSH,
            reason="missing_paramiko",
            evidence={"install": "pip install paramiko"},
        )

    port = int((device.get("probes") or {}).get("ssh_port") or device.get("ssh_port") or 22)
    remote_out = f"/tmp/pqdisco_{host_id}_{uuid.uuid4().hex[:8]}.jsonl"
    py_local = collectors_dir() / "unix" / "collect_host_crypto.py"
    sh_local = collectors_dir() / "unix" / "collect_host_crypto.sh"
    if not py_local.is_file() and not sh_local.is_file():
        return _write_collector_error(
            out_raw,
            prefix=prefix,
            customer_id=customer_id,
            host_id=host_id,
            connect_host=connect_host,
            collector=REMOTE_COLLECTOR_SSH,
            reason="collector script not found in agent bundle",
            evidence={"expected": [str(py_local), str(sh_local)]},
        )
    wants_jump = device_wants_jump(device, profile)
    jump = resolve_jump_for_device(device, profile) if wants_jump else None
    if wants_jump and not jump:
        return _write_collector_error(
            out_raw,
            prefix=prefix,
            customer_id=customer_id,
            host_id=host_id,
            connect_host=connect_host,
            collector=REMOTE_COLLECTOR_SSH,
            reason="missing_jump_host",
            evidence={
                "hint": "set probes.jump_host or via_jump: bastion.example when via_jump is enabled",
            },
        )
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    jump_client = None
    try:
        connect_kw: dict[str, Any] = {
            "hostname": connect_host,
            "port": port,
            "username": auth["username"],
            "timeout": 60,
            "allow_agent": False,
            "look_for_keys": False,
        }
        if auth["key_path"]:
            connect_kw["key_filename"] = auth["key_path"]
        else:
            connect_kw["password"] = auth["password"]
        if jump:
            jump_client = paramiko.SSHClient()
            jump_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            jump_user = (
                jump.get("user")
                or auth["username"]
                or os.environ.get("SSH_USER")
                or os.environ.get("USER")
                or os.environ.get("USERNAME")
                or "root"
            )
            jump_kw: dict[str, Any] = {
                "hostname": jump["host"],
                "port": int(jump.get("port") or 22),
                "username": jump_user,
                "timeout": 60,
                "allow_agent": False,
                "look_for_keys": False,
            }
            if auth["key_path"]:
                jump_kw["key_filename"] = auth["key_path"]
            elif auth["password"]:
                jump_kw["password"] = auth["password"]
            jump_client.connect(**jump_kw)
            transport = jump_client.get_transport()
            if transport is None:
                raise RuntimeError("jump host transport unavailable")
            channel = transport.open_channel(
                "direct-tcpip",
                (connect_host, port),
                ("127.0.0.1", 0),
            )
            connect_kw["sock"] = channel
            connect_kw["hostname"] = connect_host
        client.connect(**connect_kw)
        remote_temps: list[str] = [remote_out]
        try:
            if py_local.is_file():
                remote_script = f"/tmp/pqdisco_collect_{uuid.uuid4().hex[:8]}.py"
                remote_temps.append(remote_script)
                with client.open_sftp() as sftp:
                    sftp.put(str(py_local), remote_script)
                cmd = f"python3 {shlex.quote(remote_script)} {shlex.quote(remote_out)}"
            else:
                remote_script = f"/tmp/pqdisco_collect_{uuid.uuid4().hex[:8]}.sh"
                remote_temps.append(remote_script)
                with client.open_sftp() as sftp:
                    sftp.put(str(sh_local), remote_script)
                cmd = f"bash {shlex.quote(remote_script)} {shlex.quote(remote_out)}"
            _stdin, stdout, stderr = client.exec_command(cmd, timeout=120)
            exit_code = stdout.channel.recv_exit_status()
            if exit_code != 0:
                err = _sanitize_collector_output(stderr.read().decode("utf-8", errors="replace"), limit=1500)
                return _write_collector_error(
                    out_raw,
                    prefix=prefix,
                    customer_id=customer_id,
                    host_id=host_id,
                    connect_host=connect_host,
                    collector=REMOTE_COLLECTOR_SSH,
                    reason="ssh_collector_failed",
                    evidence={"exit_code": exit_code, "stderr": err},
                )
            with client.open_sftp() as sftp:
                with sftp.open(remote_out, "r") as rf:
                    payload = rf.read().decode("utf-8", errors="replace")
        finally:
            for remote_path in remote_temps:
                try:
                    with client.open_sftp() as sftp:
                        sftp.remove(remote_path)
                except Exception:  # noqa: BLE001 — best-effort cleanup of remote temps
                    pass
    except Exception as exc:  # noqa: BLE001
        return _write_collector_error(
            out_raw,
            prefix=prefix,
            customer_id=customer_id,
            host_id=host_id,
            connect_host=connect_host,
            collector=REMOTE_COLLECTOR_SSH,
            reason="ssh_connection_failed",
            evidence={"error": _sanitize_collector_output(str(exc), limit=500)},
        )
    finally:
        client.close()
        if jump_client is not None:
            jump_client.close()

    out_raw.mkdir(parents=True, exist_ok=True)
    out_file = out_raw / host_scoped_raw_name(prefix, customer_id, host_id)
    if not payload.strip():
        return _write_collector_error(
            out_raw,
            prefix=prefix,
            customer_id=customer_id,
            host_id=host_id,
            connect_host=connect_host,
            collector=REMOTE_COLLECTOR_SSH,
            reason="ssh_empty_output",
        )
    out_file.write_text(payload if payload.endswith("\n") else payload + "\n", encoding="utf-8")
    return out_file


def collect_remote_devices(profile: dict[str, Any], out_raw: Path) -> list[Path]:
    """Run remote_winrm / remote_ssh collectors for profile devices."""
    from pqdisco.proc import is_cancel_requested

    customer_id = _customer_id(profile)
    written: list[Path] = []
    for device in _devices_for_remote(profile):
        if is_cancel_requested():
            break
        mode = str(device.get("collection") or "").strip().lower()
        if mode == "remote_winrm":
            written.append(_collect_winrm_device(device, profile, out_raw, customer_id))
        elif mode == "remote_ssh":
            written.append(_collect_ssh_device(device, profile, out_raw, customer_id))
    return written