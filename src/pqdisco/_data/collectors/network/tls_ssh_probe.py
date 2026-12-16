#!/usr/bin/env python3
"""Active TLS and SSH probes — standard stdlib/banner or deep sslyze/paramiko enumeration."""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

# Allow running as script without install
_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT / "orchestrator") not in sys.path:
    sys.path.insert(0, str(_ROOT / "orchestrator"))

from pqdisco import artifacts, certinfo  # noqa: E402
from pqdisco.schema import dumps_jsonl, make_finding  # noqa: E402

CONFIDENCE_DEEP = 0.9
CONFIDENCE_STDLIB = 0.7
CONFIDENCE_BANNER = 0.4

_TLS_VERSION_TOKEN_MAP = {
    "tlsv1": "TLSv1.0",
    "tlsv1.0": "TLSv1.0",
    "tls 1.0": "TLSv1.0",
    "tlsv1.1": "TLSv1.1",
    "tls 1.1": "TLSv1.1",
    "tlsv1.2": "TLSv1.2",
    "tls 1.2": "TLSv1.2",
    "tlsv1.3": "TLSv1.3",
    "tls 1.3": "TLSv1.3",
}

_PQ_SUBSTRINGS = (
    "MLKEM",
    "ML-KEM",
    "KYBER",
    "X25519MLKEM",
    "SECP256R1MLKEM",
    "SECP384R1MLKEM",
    "X25519_MLKEM",
    "SECP256R1_MLKEM",
    "SECP384R1_MLKEM",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_tls_version_token(version: str | None) -> str | None:
    """Map a negotiated TLS version string to a rule-aligned token (no TLSv1.3 → TLSv1.0 bleed)."""
    if not version:
        return None
    key = version.strip().lower().replace("_", ".")
    if key in _TLS_VERSION_TOKEN_MAP:
        return _TLS_VERSION_TOKEN_MAP[key]
    return None


def append_tls_version_token(algorithms: list[str], version: str | None) -> None:
    token = normalize_tls_version_token(version)
    if token and token not in algorithms:
        algorithms.append(token)


def is_pq_hybrid_name(name: str) -> bool:
    upper = (name or "").upper().replace("-", "").replace("_", "")
    return any(pat.replace("-", "").replace("_", "") in upper for pat in _PQ_SUBSTRINGS)


def pq_hybrid_tokens_from_names(names: Iterable[str]) -> list[str]:
    out: list[str] = []
    for raw in names:
        text = str(raw or "").strip()
        if not text:
            continue
        if is_pq_hybrid_name(text) and text not in out:
            out.append(text)
    return out


def merge_unique_algorithms(algorithms: list[str], items: Iterable[str]) -> None:
    for item in items:
        s = str(item).strip()
        if s and s not in algorithms:
            algorithms.append(s)


# OpenSSL 3.5+ name for the TLS 1.3 hybrid group (X25519 + ML-KEM-768).
HYBRID_MLKEM_GROUP = "X25519MLKEM768"
_OPENSSL_VER_RE = re.compile(r"OpenSSL\s+(\d+)\.(\d+)(?:\.(\d+))?", re.I)
_SCLIENT_GROUP_RE = re.compile(
    r"(?:Negotiated TLS ?1\.3 group:|(?:Server|Peer) Temp Key:|^Group:)\s*([A-Za-z0-9_+-]+)",
    re.I | re.M,
)


def parse_openssl_version(text: str) -> tuple[int, ...] | None:
    """Numeric version from ``openssl version`` (``OpenSSL 3.5.0 8 Apr 2025``)."""
    match = _OPENSSL_VER_RE.search(text or "")
    if not match:
        return None
    parts = [int(match.group(1)), int(match.group(2))]
    if match.group(3):
        parts.append(int(match.group(3)))
    return tuple(parts)


def openssl_offers_hybrid_group(version: tuple[int, ...] | None, *, minimum: tuple[int, ...] = (3, 5)) -> bool:
    """True when this OpenSSL can offer ``X25519MLKEM768`` (3.5+)."""
    if not version:
        return False
    width = max(len(version), len(minimum))
    left = version + (0,) * (width - len(version))
    right = minimum + (0,) * (width - len(minimum))
    return left >= right


def parse_s_client_negotiated_group(text: str) -> str | None:
    """Negotiated group from ``openssl s_client`` text. Prefers a hybrid ML-KEM name."""
    names = [match.group(1).rstrip(",") for match in _SCLIENT_GROUP_RE.finditer(text or "")]
    names = [name for name in names if name]
    for name in names:
        if is_pq_hybrid_name(name):
            return name
    return names[0] if names else None


def _default_openssl_runner(argv: list[str], timeout: float) -> str:
    """Run openssl by absolute path (never a cwd copy). Stdin is closed so s_client exits."""
    from pqdisco.proc import disable_cwd_exe_search, get_runner

    disable_cwd_exe_search()
    exe = shutil.which("openssl")
    if not exe:
        raise FileNotFoundError("openssl")
    completed = get_runner()(
        [exe, *argv[1:]],
        capture_output=True,
        text=True,
        timeout=timeout,
        input="",
    )
    out = completed.stdout or ""
    err = completed.stderr or ""
    return out + (("\n" + err) if err else "")


def offer_hybrid_mlkem_group(
    host: str,
    port: int = 443,
    *,
    sni: str | None = None,
    timeout: float = 12.0,
    version_text: str | None = None,
    s_client_text: str | None = None,
    runner: Callable[[list[str], float], str] | None = None,
) -> dict[str, Any]:
    """Offer ``X25519MLKEM768`` when local OpenSSL is 3.5 or newer.

    Older or missing OpenSSL does not open a connection. Tests pass ``version_text``,
    ``s_client_text``, or ``runner`` and never touch the network.
    """
    result: dict[str, Any] = {
        "group": HYBRID_MLKEM_GROUP,
        "offered": False,
        "selected": False,
        "negotiated_group": None,
        "openssl_version": None,
        "reason": "openssl_missing",
    }
    if (
        not host
        or host.startswith("-")
        or any(ch in host for ch in " \t\r\n")
        or not (1 <= int(port) <= 65535)
    ):
        result["reason"] = "bad_target"
        return result
    run = runner or _default_openssl_runner
    if version_text is None:
        try:
            version_text = run(["openssl", "version"], min(float(timeout), 10.0))
        except Exception as exc:  # noqa: BLE001 — missing binary or timeout is evidence, not a crash
            result["error"] = type(exc).__name__
            return result
    version = parse_openssl_version(version_text or "")
    first = (version_text or "").strip().splitlines()
    result["openssl_version"] = (first[0][:120] if first else None)
    if not openssl_offers_hybrid_group(version):
        result["reason"] = "openssl_below_3_5" if version else "openssl_version_unparsed"
        return result
    if s_client_text is None:
        argv = [
            "openssl",
            "s_client",
            "-connect",
            f"{host}:{int(port)}",
            "-servername",
            sni or host,
            "-groups",
            HYBRID_MLKEM_GROUP,
            "-brief",
        ]
        try:
            s_client_text = run(argv, float(timeout))
        except Exception as exc:  # noqa: BLE001
            result["offered"] = True
            result["reason"] = "handshake_error"
            result["error"] = type(exc).__name__
            return result
    result["offered"] = True
    negotiated = parse_s_client_negotiated_group(s_client_text or "")
    result["negotiated_group"] = negotiated
    result["selected"] = bool(negotiated and is_pq_hybrid_name(negotiated))
    result["reason"] = "negotiated" if negotiated else "no_group_in_handshake"
    return result


def _sslyze_importable() -> bool:
    return importlib.util.find_spec("sslyze") is not None


def _paramiko_importable() -> bool:
    return importlib.util.find_spec("paramiko") is not None


class _ChannelAsSocket:
    """Minimal socket adapter for a Paramiko direct-tcpip channel."""

    def __init__(self, channel: Any) -> None:
        self._ch = channel

    def send(self, data: bytes) -> int:
        return self._ch.send(data)

    def recv(self, bufsize: int) -> bytes:
        return self._ch.recv(bufsize)

    def close(self) -> None:
        self._ch.close()

    def settimeout(self, timeout: float | None) -> None:
        self._ch.settimeout(timeout)

    def getsockname(self) -> tuple[str, int]:
        return ("127.0.0.1", 0)

    def getpeername(self) -> tuple[str, int]:
        return ("0.0.0.0", 0)


def _normalize_jump_raw(raw: Any) -> dict[str, Any] | None:
    if not raw:
        return None
    if isinstance(raw, str):
        s = raw.strip()
        if not s or s.lower() in {"1", "true", "yes", "on"}:
            # Boolean-ish string — needs probes.jump_host elsewhere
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


def parse_jump_host(profile: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize ``probes.jump_host`` (or legacy ``ssh_jump_host``) from a profile."""
    probes = profile.get("probes") or {}
    return _normalize_jump_raw(probes.get("jump_host") or profile.get("ssh_jump_host"))


def resolve_jump_for_target(
    target: dict[str, Any] | None,
    profile: dict[str, Any],
) -> dict[str, Any] | None:
    """Profile jump_host, or per-device ``via_jump: bastion.host`` hostname hint."""
    base = parse_jump_host(profile)
    if base:
        return base
    if isinstance(target, dict):
        return _normalize_jump_raw(target.get("via_jump"))
    return None


def jump_host_label(jump: dict[str, Any] | None) -> str | None:
    if not jump:
        return None
    user = jump.get("user")
    prefix = f"{user}@" if user else ""
    return f"{prefix}{jump['host']}:{jump.get('port', 22)}"


def _jump_route_evidence(
    jump: dict[str, Any] | None,
    target_host: str,
    target_port: int,
    *,
    via_jump: bool,
    jump_requested: bool = False,
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "via_jump": bool(via_jump and jump),
        "target_host": target_host,
        "target_port": target_port,
    }
    if jump_requested and not jump:
        ev["via_jump_unresolved"] = True
    label = jump_host_label(jump)
    if label:
        ev["jump_host"] = label
    return ev


def _merge_route_evidence(finding: dict[str, Any], route: dict[str, Any]) -> None:
    if not route:
        return
    ev = finding.setdefault("evidence", {})
    ev.update(route)


def _truthy_via_jump(value: Any) -> bool:
    if value is True:
        return True
    if value is False or value is None:
        return False
    if isinstance(value, str):
        s = value.strip().lower()
        return bool(s) and s not in {"0", "false", "no", "off"}
    return bool(value)


def target_via_jump(target: dict[str, Any] | None, profile: dict[str, Any]) -> bool:
    """True when target/device requests jump routing (bool or non-empty bastion hint)."""
    if isinstance(target, dict) and _truthy_via_jump(target.get("via_jump")):
        return True
    probes = profile.get("probes") or {}
    return _truthy_via_jump(probes.get("via_jump"))


def profile_concurrency(profile: dict[str, Any]) -> int:
    probes = profile.get("probes") or {}
    try:
        n = int(probes.get("concurrency", 8))
    except (TypeError, ValueError):
        n = 8
    return max(1, min(32, n))


def _connect_jump_host(
    jump: dict[str, Any],
    timeout: float = 30.0,
    *,
    username: str | None = None,
    password: str | None = None,
    key_path: str | None = None,
) -> Any:
    import paramiko  # type: ignore

    user = (
        username
        or jump.get("user")
        or os.environ.get("SSH_USER")
        or os.environ.get("USER")
        or os.environ.get("USERNAME")
        or "root"
    )
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kw: dict[str, Any] = {
        "hostname": jump["host"],
        "port": int(jump.get("port") or 22),
        "username": str(user),
        "timeout": timeout,
        "banner_timeout": timeout,
        "auth_timeout": timeout,
        "allow_agent": True,
        "look_for_keys": True,
    }
    key = (key_path or os.environ.get("SSH_KEY_PATH") or "").strip()
    pwd = (password if password is not None else (os.environ.get("SSH_PASSWORD") or "")).strip()
    if key:
        connect_kw["key_filename"] = key
    elif pwd:
        connect_kw["password"] = pwd
    client.connect(**connect_kw)
    return client


def _pipe_stream(src: Any, dst: Any, bufsize: int = 8192) -> None:
    try:
        while True:
            chunk = src.recv(bufsize)
            if not chunk:
                break
            dst.sendall(chunk)
    except Exception:
        pass
    with contextlib.suppress(Exception):
        dst.shutdown(socket.SHUT_WR) if hasattr(dst, "shutdown") else None


@contextlib.contextmanager
def jump_local_forward(
    jump: dict[str, Any],
    target_host: str,
    target_port: int,
    *,
    timeout: float = 30.0,
    username: str | None = None,
    password: str | None = None,
    key_path: str | None = None,
):
    """SSH local port forward via bastion (direct-tcpip) to target_host:target_port.

    Yields ``(local_host, local_port)`` bound on 127.0.0.1 for TLS/WinRM clients.
    Optional username/password/key_path override agent/default-key auth (same as remote_ssh).
    """
    jump_client = _connect_jump_host(
        jump,
        timeout=timeout,
        username=username,
        password=password,
        key_path=key_path,
    )
    transport = jump_client.get_transport()
    if transport is None:
        jump_client.close()
        raise RuntimeError("jump host SSH transport unavailable")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(32)
    local_port = server.getsockname()[1]
    stop = threading.Event()

    def accept_loop() -> None:
        while not stop.is_set():
            server.settimeout(1.0)
            try:
                client_sock, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                chan = transport.open_channel(
                    "direct-tcpip",
                    (target_host, target_port),
                    ("127.0.0.1", 0),
                )
                threading.Thread(
                    target=_pipe_stream, args=(client_sock, chan), daemon=True
                ).start()
                threading.Thread(
                    target=_pipe_stream, args=(chan, client_sock), daemon=True
                ).start()
            except Exception:
                client_sock.close()

    worker = threading.Thread(target=accept_loop, daemon=True)
    worker.start()
    try:
        yield ("127.0.0.1", local_port)
    finally:
        stop.set()
        with contextlib.suppress(OSError):
            server.close()
        jump_client.close()


# Back-compat alias for in-module TLS probe call sites.
_jump_tls_tunnel = jump_local_forward


@contextlib.contextmanager
def _jump_ssh_sock(
    jump: dict[str, Any],
    target_host: str,
    target_port: int,
    *,
    timeout: float = 30.0,
):
    jump_client = _connect_jump_host(jump, timeout=timeout)
    transport = jump_client.get_transport()
    if transport is None:
        jump_client.close()
        raise RuntimeError("jump host SSH transport unavailable")
    chan = transport.open_channel(
        "direct-tcpip",
        (target_host, target_port),
        ("127.0.0.1", 0),
    )
    sock = _ChannelAsSocket(chan)
    try:
        yield sock, jump_client
    finally:
        with contextlib.suppress(Exception):
            chan.close()
        jump_client.close()


@contextlib.contextmanager
def _tls_connect_address(
    jump: dict[str, Any] | None,
    via_jump: bool,
    host: str,
    port: int,
    timeout: float,
):
    if via_jump and jump:
        with _jump_tls_tunnel(jump, host, port, timeout=timeout) as local:
            yield local
    else:
        yield (host, port)


def _resolve_testssl_script(profile: dict[str, Any]) -> Path | None:
    from pqdisco.doctor import resolve_testssl_path

    return resolve_testssl_path(profile)


def parse_testssl_json(payload: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """Extract TLS protocol tokens and cipher names from testssl.sh JSON (no invented data)."""
    algorithms: list[str] = []
    evidence: dict[str, Any] = {"probe_method": "testssl"}
    rows = payload.get("scanResult") or payload.get("scanResults") or []
    if not isinstance(rows, list):
        evidence["testssl_error"] = "unexpected_json_shape"
        return algorithms, evidence

    cipher_names: list[str] = []
    protocols_finding = ""
    chain_pems: list[tuple[int, str]] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        iid = str(item.get("id") or "")
        finding = str(item.get("finding") or "")
        if iid == "protocols":
            protocols_finding = finding
        base_id = iid.split(" <", 1)[0]
        if base_id in {"cert_signatureAlgorithm", "cert_keySize", "cert_chain_of_trust"}:
            evidence.setdefault(f"testssl_{base_id}", finding)
        if base_id in {"cert", "intermediate_cert"} and "BEGIN CERTIFICATE" in finding:
            m = re.search(r"<#(\d+)>", iid)
            chain_pems.append((0 if base_id == "cert" else int(m.group(1)) if m else 99, finding))
        low_id = iid.lower()
        if low_id.startswith("cipher-") or low_id in {"cipherlists", "ciphercategories"}:
            for part in finding.replace("/", " ").replace(",", " ").split():
                token = part.strip()
                if not token or token.lower() in {"offered", "not", "ok", "warn", "info"}:
                    continue
                if len(token) > 6 and any(c.isalpha() for c in token):
                    cipher_names.append(token)

    if protocols_finding:
        evidence["testssl_protocols_finding"] = protocols_finding
        for segment in protocols_finding.split(","):
            seg_low = segment.lower().strip()
            if not seg_low or "not offered" in seg_low:
                continue
            for label, token in (
                ("TLS 1.3", "TLS 1.3"),
                ("TLS 1.2", "TLS 1.2"),
                ("TLS 1.1", "TLS 1.1"),
                ("TLS 1.0", "TLS 1.0"),
            ):
                if label.lower() in seg_low:
                    append_tls_version_token(algorithms, token)

    merge_unique_algorithms(algorithms, sorted(set(cipher_names)))
    evidence["cipher_suites"] = sorted(set(cipher_names))
    if protocols_finding:
        evidence["tls_versions_supported"] = [
            v for v in ("TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3") if v in algorithms
        ]
    evidence["testssl_scan_rows"] = len(rows)
    if chain_pems:
        ders: list[bytes] = []
        for _, pem in sorted(chain_pems, key=lambda r: r[0]):
            ders.extend(certinfo.split_pem_bundle(pem.replace("\\n", "\n")))
        _attach_chain(evidence, ders, "testssl")
    merge_unique_algorithms(algorithms, pq_hybrid_tokens_from_names(algorithms))
    return algorithms, evidence


def _run_testssl_scan(
    connect_host: str,
    connect_port: int,
    *,
    sni: str | None,
    script: Path,
    timeout: float,
) -> tuple[list[str], dict[str, Any]]:
    bash = shutil.which("bash")
    evidence: dict[str, Any] = {"probe_method": "testssl", "testssl_script": str(script)}
    if not bash and sys.platform != "win32":
        evidence["testssl_error"] = "bash not on PATH"
        return [], evidence
    bash_exe = bash or "bash"
    target = f"{connect_host}:{connect_port}"
    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".json",
        delete=False,
        encoding="utf-8",
    ) as tmp:
        json_path = Path(tmp.name)
    cmd = [
        bash_exe,
        str(script),
        "--quiet",
        "--jsonfile-pretty",
        str(json_path),
    ]
    if sni:
        cmd.extend(["--sni", sni])
    cmd.append(target)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(int(timeout * 4), 60),
            check=False,
        )
        evidence["testssl_exit_code"] = proc.returncode
        if proc.stderr:
            evidence["testssl_stderr"] = proc.stderr[-2000:]
        if not json_path.is_file() or json_path.stat().st_size == 0:
            evidence["testssl_error"] = "no_json_output"
            return [], evidence
        raw = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
        algorithms, parsed = parse_testssl_json(raw if isinstance(raw, dict) else {})
        evidence.update(parsed)
        return algorithms, evidence
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        evidence["testssl_error"] = str(exc)
        return [], evidence
    finally:
        with contextlib.suppress(OSError):
            json_path.unlink(missing_ok=True)


def _merge_testssl_into_finding(
    finding: dict[str, Any],
    algorithms: list[str],
    testssl_evidence: dict[str, Any],
) -> None:
    if not algorithms and not testssl_evidence.get("testssl_error"):
        return
    ev = finding.setdefault("evidence", {})
    ev["testssl"] = testssl_evidence
    if testssl_evidence.get("cert_chain") and not ev.get("cert_chain"):
        ev["cert_chain"] = testssl_evidence["cert_chain"]
        ev["cert_chain_source"] = testssl_evidence.get("cert_chain_source")
    if algorithms:
        merge_unique_algorithms(finding.setdefault("algorithms", []), algorithms)


def resolve_probe_depth(
    explicit: str | None,
    *,
    deep_tools_ok: bool,
) -> str:
    if explicit in ("standard", "deep"):
        return explicit
    return "deep" if deep_tools_ok else "standard"


def parse_sslyze_evidence(evidence: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """Build algorithm list and enriched evidence from a normalized sslyze scan dict (for tests and runtime)."""
    algorithms: list[str] = []
    out_evidence = dict(evidence)

    for ver in evidence.get("tls_versions_supported") or []:
        append_tls_version_token(algorithms, str(ver))

    for cipher in evidence.get("cipher_suites") or []:
        merge_unique_algorithms(algorithms, [str(cipher)])

    for group in evidence.get("supported_groups") or evidence.get("elliptic_curves") or []:
        merge_unique_algorithms(algorithms, [str(group)])

    for tok in pq_hybrid_tokens_from_names(algorithms):
        if tok not in algorithms:
            algorithms.append(tok)

    if evidence.get("negotiated_tls_version"):
        append_tls_version_token(algorithms, str(evidence["negotiated_tls_version"]))
    if evidence.get("negotiated_cipher"):
        merge_unique_algorithms(algorithms, [str(evidence["negotiated_cipher"])])

    return algorithms, out_evidence


def peer_chain_der(ssock: Any) -> tuple[list[bytes], str]:
    """Served certificate chain (DER, leaf first) without verification.

    Python 3.13+ exposes ``get_unverified_chain``; 3.10-3.12 have the same call on
    the private ``_sslobj``. Older runtimes fall back to the leaf only.
    """
    try:
        if hasattr(ssock, "get_unverified_chain"):
            chain = ssock.get_unverified_chain() or []
            ders = [c if isinstance(c, (bytes, bytearray)) else ssl.PEM_cert_to_DER_cert(c) for c in chain]
            if ders:
                return [bytes(d) for d in ders], "unverified_chain"
        sslobj = getattr(ssock, "_sslobj", None)
        if sslobj is not None and hasattr(sslobj, "get_unverified_chain"):
            import _ssl  # type: ignore

            ders = [c.public_bytes(_ssl.ENCODING_DER) for c in (sslobj.get_unverified_chain() or [])]
            if ders:
                return ders, "unverified_chain"
    except Exception:  # noqa: BLE001
        pass
    leaf = ssock.getpeercert(binary_form=True)
    return ([leaf] if leaf else []), "leaf_only"


def _attach_chain(evidence: dict[str, Any], ders: list[bytes], source: str) -> None:
    if not ders or evidence.get("cert_chain"):
        return
    evidence["cert_chain"] = [certinfo.compact(d) for d in certinfo.describe_chain(ders[:10])]
    evidence["cert_chain_source"] = source


def chain_findings(tls_finding: dict[str, Any]) -> list[dict[str, Any]]:
    """One ``x509_chain`` finding per served certificate (leaf / intermediate / root)."""
    ev = tls_finding.get("evidence") or {}
    chain = ev.get("cert_chain") or []
    if not chain:
        return []
    host = str(tls_finding.get("host") or "")
    port = ev.get("port")
    top = chain[-1]
    anchor_issuer = top.get("issuer") if top.get("role") != "root" else top.get("subject")
    extra = {k: tls_finding[k] for k in ("criticality", "device_name", "role") if tls_finding.get(k)}
    out = []
    for c in chain:
        algos = certinfo.cert_tokens(c)
        cev = {
            **{k: v for k, v in c.items() if k != "role"},
            "cert_role": c.get("role") or "leaf",
            "port": port,
            "chain_len": len(chain),
            "chain_source": ev.get("cert_chain_source"),
            "anchor_issuer": anchor_issuer,
        }
        if c.get("key_size"):
            cev["key_size"] = c["key_size"]
        out.append(
            make_finding(
                host=host,
                surface="x509_chain",
                algorithms=algos,
                evidence=cev,
                collector="network.tls_ssh_probe",
                key=f"{host}:{port}:chain:{c.get('position', 0)}",
                extra=extra or None,
                confidence=0.9 if c.get("parser") != "none" else 0.3,
            )
        )
    return out


def _meta_to_evidence(meta: dict[str, Any], evidence: dict[str, Any]) -> None:
    for k in ("device", "criticality", "data_longevity", "role"):
        if meta.get(k):
            evidence[k] = meta[k]


def _extra_from_meta(meta: dict[str, Any]) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    if meta.get("criticality"):
        extra["criticality"] = meta["criticality"]
    if meta.get("device"):
        extra["device_name"] = meta["device"]
    if meta.get("role"):
        extra["role"] = meta["role"]
    return extra


def _tls_ssl_context(version: ssl.TLSVersion) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = version
    ctx.maximum_version = version
    return ctx


def probe_tls_stdlib_multi(
    host: str,
    port: int = 443,
    sni: str | None = None,
    timeout: float = 8.0,
    device_meta: dict[str, Any] | None = None,
    *,
    connect_host: str | None = None,
    connect_port: int | None = None,
) -> dict[str, Any]:
    sni = sni or host
    peer_host = connect_host or host
    peer_port = int(connect_port if connect_port is not None else port)
    algorithms: list[str] = []
    evidence: dict[str, Any] = {
        "port": port,
        "sni": sni,
        "probe_method": "stdlib_multi",
    }
    meta = device_meta or {}
    _meta_to_evidence(meta, evidence)

    version_attempts: list[tuple[str, ssl.TLSVersion]] = []
    if hasattr(ssl, "TLSVersion"):
        version_attempts = [
            ("TLS 1.0", ssl.TLSVersion.TLSv1),
            ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
            ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
            ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
        ]

    supported: list[dict[str, Any]] = []
    errors: list[str] = []

    for label, tls_ver in version_attempts:
        try:
            ctx = _tls_ssl_context(tls_ver)
            with socket.create_connection((peer_host, peer_port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                    negotiated = ssock.version()
                    cipher = ssock.cipher()
                    row = {"probe_label": label, "tls_version": negotiated, "cipher": cipher}
                    supported.append(row)
                    if negotiated:
                        append_tls_version_token(algorithms, negotiated)
                    if cipher:
                        merge_unique_algorithms(algorithms, [cipher[0]])
                    if hasattr(ssock, "selected_alpn_protocol"):
                        alpn = ssock.selected_alpn_protocol()
                        if alpn:
                            evidence.setdefault("alpn", alpn)
        except Exception as exc:
            errors.append(f"{label}: {exc}")

    evidence["versions_tested"] = [v[0] for v in version_attempts]
    evidence["versions_connected"] = supported
    if errors:
        evidence["version_errors"] = errors
    if not supported:
        evidence["error"] = errors[-1] if errors else "no_tls_version_connected"
        merge_unique_algorithms(algorithms, ["tls_probe_failed"])

    # Best-effort cert from default context (highest mutually supported)
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((peer_host, peer_port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                if cert:
                    evidence["peer_subject"] = cert.get("subject")
                    evidence["peer_notAfter"] = cert.get("notAfter")
                der = ssock.getpeercert(binary_form=True)
                if der:
                    evidence["peer_cert_der_len"] = len(der)
                _attach_chain(evidence, *peer_chain_der(ssock))
                if hasattr(ssock, "selected_alpn_protocol"):
                    alpn = ssock.selected_alpn_protocol()
                    if alpn:
                        evidence["alpn"] = alpn
    except Exception as exc:
        if "error" not in evidence:
            evidence["cert_error"] = str(exc)

    merge_unique_algorithms(algorithms, pq_hybrid_tokens_from_names(algorithms))

    return make_finding(
        host=host,
        surface="tls",
        algorithms=algorithms or ["unknown_tls"],
        evidence=evidence,
        collector="network.tls_ssh_probe",
        key=f"{host}:{port}",
        extra=_extra_from_meta(meta) or None,
        confidence=CONFIDENCE_STDLIB,
    )


_CIPHER_FIELD_TO_VERSION: dict[str, str] = {
    "tls_1_0_cipher_suites": "TLS 1.0",
    "tls_1_1_cipher_suites": "TLS 1.1",
    "tls_1_2_cipher_suites": "TLS 1.2",
    "tls_1_3_cipher_suites": "TLS 1.3",
}


def probe_tls_sslyze(
    host: str,
    port: int = 443,
    sni: str | None = None,
    timeout: float = 8.0,
    device_meta: dict[str, Any] | None = None,
    *,
    connect_host: str | None = None,
    connect_port: int | None = None,
) -> dict[str, Any]:
    from sslyze import (  # type: ignore
        Scanner,
        ScanCommand,
        ServerNetworkConfiguration,
        ServerNetworkLocation,
        ServerScanRequest,
    )

    sni = sni or host
    peer_host = connect_host or host
    peer_port = int(connect_port if connect_port is not None else port)
    meta = device_meta or {}
    evidence: dict[str, Any] = {
        "port": port,
        "sni": sni,
        "probe_method": "sslyze",
    }
    _meta_to_evidence(meta, evidence)

    location = ServerNetworkLocation(hostname=peer_host, port=peer_port)
    network_config = ServerNetworkConfiguration(tls_server_name_indication=sni)
    scan_commands = {
        ScanCommand.CERTIFICATE_INFO,
        ScanCommand.TLS_1_0_CIPHER_SUITES,
        ScanCommand.TLS_1_1_CIPHER_SUITES,
        ScanCommand.TLS_1_2_CIPHER_SUITES,
        ScanCommand.TLS_1_3_CIPHER_SUITES,
        ScanCommand.ELLIPTIC_CURVES,
    }
    request = ServerScanRequest(
        server_location=location,
        network_configuration=network_config,
        scan_commands=scan_commands,
    )

    scanner = Scanner(per_server_concurrent_connections_limit=2)
    scanner.queue_scans([request])
    results = list(scanner.get_results())
    if not results:
        evidence["error"] = "sslyze_no_results"
        return make_finding(
            host=host,
            surface="tls",
            algorithms=["tls_probe_failed"],
            evidence=evidence,
            collector="network.tls_ssh_probe",
            key=f"{host}:{port}",
            extra=_extra_from_meta(meta) or None,
            confidence=CONFIDENCE_STDLIB,
        )

    scan_result = results[0]
    evidence["sslyze_scan_status"] = str(getattr(scan_result, "scan_status", ""))
    evidence["sslyze_connectivity"] = str(getattr(scan_result, "connectivity_status", ""))

    cipher_names: list[str] = []
    tls_versions_supported: list[str] = []
    groups: list[str] = []
    cert_summary: list[dict[str, str]] = []

    attempts = getattr(scan_result, "scan_result", None)
    if attempts is not None:
        for field, ver_label in _CIPHER_FIELD_TO_VERSION.items():
            attempt = getattr(attempts, field, None)
            if attempt is None or getattr(attempt, "result", None) is None:
                err = getattr(attempt, "error_reason", None)
                if err:
                    evidence.setdefault("sslyze_errors", []).append(f"{field}: {err}")
                continue
            result = attempt.result
            accepted = getattr(result, "accepted_cipher_suites", None) or []
            if accepted:
                tls_versions_supported.append(ver_label)
            for row in accepted:
                name = getattr(getattr(row, "cipher_suite", None), "name", None) or str(row)
                cipher_names.append(str(name))

        cert_attempt = getattr(attempts, "certificate_info", None)
        if cert_attempt and getattr(cert_attempt, "result", None):
            cert_result = cert_attempt.result
            deployments = getattr(cert_result, "certificate_deployments", None) or []
            if deployments:
                try:
                    from cryptography.hazmat.primitives.serialization import Encoding

                    received = getattr(deployments[0], "received_certificate_chain", None) or []
                    _attach_chain(
                        evidence, [c.public_bytes(Encoding.DER) for c in received], "sslyze_deployment"
                    )
                except Exception as exc:  # noqa: BLE001
                    evidence["cert_chain_error"] = str(exc)
            for dep in deployments[:3]:
                leaf = getattr(dep, "leaf_certificate_subject", None)
                fp = getattr(dep, "leaf_certificate_fingerprint_sha256", None)
                entry: dict[str, str] = {}
                if leaf:
                    entry["subject"] = str(leaf)
                if fp:
                    entry["sha256"] = str(fp)
                if entry:
                    cert_summary.append(entry)

        ec_attempt = getattr(attempts, "elliptic_curves", None)
        if ec_attempt and getattr(ec_attempt, "result", None):
            ec_result = ec_attempt.result
            for curve in getattr(ec_result, "supported_curves", None) or []:
                groups.append(str(getattr(curve, "name", curve)))

    evidence["cipher_suites"] = sorted(set(cipher_names))
    evidence["tls_versions_supported"] = tls_versions_supported
    evidence["supported_groups"] = sorted(set(groups))
    if cert_summary:
        evidence["cert_chain_summary"] = cert_summary

    # ALPN via quick stdlib handshake (sslyze build may not expose negotiated ALPN)
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection((peer_host, peer_port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                if hasattr(ssock, "selected_alpn_protocol"):
                    alpn = ssock.selected_alpn_protocol()
                    if alpn:
                        evidence["alpn"] = alpn
                evidence["negotiated_tls_version"] = ssock.version()
                _attach_chain(evidence, *peer_chain_der(ssock))
                ciph = ssock.cipher()
                if ciph:
                    evidence["negotiated_cipher"] = ciph[0]
    except Exception as exc:
        evidence["alpn_probe_error"] = str(exc)

    algorithms, evidence = parse_sslyze_evidence(evidence)
    if not algorithms:
        merge_unique_algorithms(algorithms, ["unknown_tls"])

    return make_finding(
        host=host,
        surface="tls",
        algorithms=algorithms,
        evidence=evidence,
        collector="network.tls_ssh_probe",
        key=f"{host}:{port}",
        extra=_extra_from_meta(meta) or None,
        confidence=CONFIDENCE_DEEP,
    )


def probe_tls_testssl(
    host: str,
    port: int = 443,
    sni: str | None = None,
    timeout: float = 8.0,
    device_meta: dict[str, Any] | None = None,
    *,
    connect_host: str | None = None,
    connect_port: int | None = None,
    testssl_script: Path,
) -> dict[str, Any]:
    sni = sni or host
    peer_host = connect_host or host
    peer_port = int(connect_port if connect_port is not None else port)
    meta = device_meta or {}
    algorithms, t_ev = _run_testssl_scan(
        peer_host,
        peer_port,
        sni=sni,
        script=testssl_script,
        timeout=timeout,
    )
    evidence: dict[str, Any] = {
        "port": port,
        "sni": sni,
        **t_ev,
    }
    _meta_to_evidence(meta, evidence)
    if not algorithms:
        merge_unique_algorithms(algorithms, ["tls_probe_failed" if evidence.get("testssl_error") else "unknown_tls"])
    return make_finding(
        host=host,
        surface="tls",
        algorithms=algorithms or ["unknown_tls"],
        evidence=evidence,
        collector="network.tls_ssh_probe",
        key=f"{host}:{port}",
        extra=_extra_from_meta(meta) or None,
        confidence=CONFIDENCE_DEEP if algorithms else CONFIDENCE_STDLIB,
    )


def probe_tls(
    host: str,
    port: int = 443,
    sni: str | None = None,
    timeout: float = 8.0,
    device_meta: dict[str, Any] | None = None,
    depth: str | None = None,
    *,
    profile: dict[str, Any] | None = None,
    jump_config: dict[str, Any] | None = None,
    via_jump: bool = False,
) -> dict[str, Any]:
    profile = profile or {}
    use_deep = resolve_probe_depth(depth, deep_tools_ok=_sslyze_importable()) == "deep"
    testssl_script = _resolve_testssl_script(profile) if use_deep else None
    use_jump = bool(via_jump and jump_config)
    route = _jump_route_evidence(
        jump_config,
        host,
        port,
        via_jump=use_jump,
        jump_requested=bool(via_jump),
    )

    if use_jump and not _paramiko_importable():
        finding = make_finding(
            host=host,
            surface="tls",
            algorithms=["tls_probe_failed"],
            evidence={
                "port": port,
                "sni": sni or host,
                "error": "paramiko required for jump TLS tunnel",
                "probe_method": "jump",
            },
            collector="network.tls_ssh_probe",
            key=f"{host}:{port}",
            extra=_extra_from_meta(device_meta or {}) or None,
            confidence=CONFIDENCE_BANNER,
        )
        _merge_route_evidence(finding, route)
        return finding

    with _tls_connect_address(jump_config, use_jump, host, port, timeout) as (
        peer_host,
        peer_port,
    ):
        conn_kw = {"connect_host": peer_host, "connect_port": peer_port}
        finding: dict[str, Any]

        if use_deep and _sslyze_importable():
            try:
                finding = probe_tls_sslyze(
                    host,
                    port,
                    sni=sni,
                    timeout=timeout,
                    device_meta=device_meta,
                    **conn_kw,
                )
            except Exception as exc:
                finding = probe_tls_stdlib_multi(
                    host,
                    port,
                    sni=sni,
                    timeout=timeout,
                    device_meta=device_meta,
                    **conn_kw,
                )
                finding["evidence"]["sslyze_fallback_reason"] = str(exc)
                finding["confidence"] = CONFIDENCE_STDLIB
        elif use_deep and testssl_script:
            finding = probe_tls_testssl(
                host,
                port,
                sni=sni,
                timeout=timeout,
                device_meta=device_meta,
                testssl_script=testssl_script,
                **conn_kw,
            )
        else:
            finding = probe_tls_stdlib_multi(
                host,
                port,
                sni=sni,
                timeout=timeout,
                device_meta=device_meta,
                **conn_kw,
            )

        if use_deep and testssl_script and finding.get("evidence", {}).get("probe_method") != "testssl":
            algos, t_ev = _run_testssl_scan(
                peer_host,
                peer_port,
                sni=sni,
                script=testssl_script,
                timeout=timeout,
            )
            _merge_testssl_into_finding(finding, algos, t_ev)

    _merge_route_evidence(finding, route)
    return finding


def parse_ssh_kexinit_lists(blob: bytes) -> dict[str, list[str]]:
    """Parse SSH_MSG_KEXINIT payload into server/client name-lists (stdlib bytes, for tests)."""
    if len(blob) < 17 or blob[0] != 20:
        return {}
    offset = 17  # message byte + cookie
    keys = (
        "kex_algorithms",
        "server_host_key_algorithms",
        "encryption_algorithms_client_to_server",
        "encryption_algorithms_server_to_client",
        "mac_algorithms_client_to_server",
        "mac_algorithms_server_to_client",
        "compression_algorithms_client_to_server",
        "compression_algorithms_server_to_client",
        "languages_client_to_server",
        "languages_server_to_client",
    )
    out: dict[str, list[str]] = {}
    for name in keys:
        nl, offset = _ssh_parse_name_list(blob, offset)
        out[name] = nl
    return out


def _ssh_parse_name_list(payload: bytes, offset: int) -> tuple[list[str], int]:
    if offset + 4 > len(payload):
        return [], offset
    (length,) = struct.unpack_from(">I", payload, offset)
    offset += 4
    end = offset + length
    raw = payload[offset:end].decode("utf-8", errors="replace") if end <= len(payload) else ""
    offset = end
    names = [p for p in raw.split(",") if p]
    return names, offset


def _try_ssh_kexinit(sock: socket.socket, timeout: float) -> dict[str, Any]:
    """Send a minimal SSH_MSG_KEXINIT after the banner; best-effort parse of server lists."""
    out: dict[str, Any] = {}
    kex = (
        b"curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256,"
        b"diffie-hellman-group14-sha256"
    )
    host_key = b"ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-rsa"
    cipher = b"chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com"
    mac = b"hmac-sha2-256,hmac-sha2-512"
    payload = bytes([20]) + os.urandom(16)
    for field in (kex, host_key, cipher, cipher, mac, mac, b"none", b"none", b"", b"", b"", b""):
        payload += struct.pack(">I", len(field)) + field
    payload += struct.pack(">B", 0) + struct.pack(">I", 0)

    block_size = 8
    pad_len = block_size - ((5 + len(payload)) % block_size)
    if pad_len < 4:
        pad_len += block_size
    packet = struct.pack(">I", 1 + len(payload) + pad_len) + bytes([pad_len]) + payload + os.urandom(pad_len)
    sock.sendall(packet)
    sock.settimeout(timeout)
    data = sock.recv(4096)
    out["kexinit_bytes"] = len(data)
    if len(data) < 5:
        return out
    plen = struct.unpack_from(">I", data, 0)[0]
    pad = data[4]
    body = data[5 : 5 + plen - 1]
    if not body or body[0] != 20:
        out["kexinit_note"] = "no_ssh_msg_kexinit_in_response"
        return out
    offset = 17  # msg type + cookie
    fields: list[str] = []
    names: list[list[str]] = []
    for _ in range(10):
        nl, offset = _ssh_parse_name_list(body, offset)
        names.append(nl)
    out["server_kex_algorithms"] = names[0] if names else []
    out["server_host_key_algorithms"] = names[1] if len(names) > 1 else []
    out["server_ciphers"] = names[2] if len(names) > 2 else []
    out["server_macs"] = names[4] if len(names) > 4 else []
    for lst in names:
        fields.extend(lst)
    out["pq_hybrid_in_kexinit"] = pq_hybrid_tokens_from_names(fields)
    return out


def probe_ssh_paramiko(
    host: str,
    port: int = 22,
    timeout: float = 8.0,
    device_meta: dict[str, Any] | None = None,
    *,
    sock: Any | None = None,
) -> dict[str, Any]:
    import paramiko  # type: ignore

    meta = device_meta or {}
    algorithms: list[str] = []
    evidence: dict[str, Any] = {"port": port, "probe_method": "paramiko"}
    _meta_to_evidence(meta, evidence)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        try:
            connect_kw: dict[str, Any] = {
                "hostname": host,
                "port": port,
                "username": "pqdisco_probe_invalid",
                "password": None,
                "timeout": timeout,
                "banner_timeout": timeout,
                "auth_timeout": timeout,
                "allow_agent": False,
                "look_for_keys": False,
            }
            if sock is not None:
                connect_kw["sock"] = sock
            client.connect(**connect_kw)
        except paramiko.AuthenticationException:
            pass
        transport = client.get_transport()
        if transport is None:
            evidence["error"] = "paramiko_no_transport"
            merge_unique_algorithms(algorithms, ["ssh_probe_failed"])
        else:
            sec = transport.get_security_options()
            negotiated_kex: list[str] = []
            engine = getattr(transport, "kex_engine", None)
            if engine is not None:
                for attr in ("name", "kex_name"):
                    val = getattr(engine, attr, None)
                    if val:
                        negotiated_kex.append(str(val))
                        break
                if not negotiated_kex:
                    negotiated_kex.append(type(engine).__name__)
            evidence["remote_kex"] = negotiated_kex
            evidence["remote_cipher"] = getattr(transport, "remote_cipher", None) or None
            evidence["remote_mac"] = getattr(transport, "remote_mac", None)
            evidence["remote_compression"] = getattr(transport, "remote_compression", None)
            host_key_type = getattr(transport, "host_key_type", None)
            if host_key_type:
                evidence["remote_server_key"] = [str(host_key_type)]
            try:
                key = transport.get_remote_server_key()
                evidence["remote_server_key"] = [key.get_name()]
                merge_unique_algorithms(algorithms, [key.get_name()])
            except Exception:
                pass
            remote_init = getattr(transport, "remote_kex_init", None)
            if remote_init:
                parsed = parse_ssh_kexinit_lists(remote_init)
                if parsed:
                    evidence["remote_kexinit_lists"] = parsed
                    merge_unique_algorithms(algorithms, parsed.get("kex_algorithms") or [])
                    merge_unique_algorithms(
                        algorithms, parsed.get("server_host_key_algorithms") or []
                    )
            evidence["client_kex_preferences"] = list(sec.kex) if sec else []
            evidence["client_cipher_preferences"] = list(sec.ciphers) if sec else []
            evidence["client_mac_preferences"] = list(sec.digests) if sec else []
            for bucket in (
                evidence.get("remote_kex") or [],
                evidence.get("remote_cipher") and [evidence["remote_cipher"]] or [],
                evidence.get("remote_mac") and [evidence["remote_mac"]] or [],
                evidence.get("remote_server_key") or [],
            ):
                merge_unique_algorithms(algorithms, bucket)
            merge_unique_algorithms(algorithms, pq_hybrid_tokens_from_names(algorithms))
            evidence["banner"] = str(getattr(transport, "remote_version", "") or "")
    except Exception as exc:
        evidence["error"] = str(exc)
        merge_unique_algorithms(algorithms, ["ssh_probe_failed"])
    finally:
        client.close()

    return make_finding(
        host=host,
        surface="ssh",
        algorithms=algorithms or ["ssh_probe_failed"],
        evidence=evidence,
        collector="network.tls_ssh_probe",
        key=f"ssh:{host}:{port}",
        extra=_extra_from_meta(meta) or None,
        confidence=CONFIDENCE_DEEP if "error" not in evidence else CONFIDENCE_BANNER,
    )


def _probe_ssh_banner_on_socket(
    sock: Any,
    timeout: float,
    evidence: dict[str, Any],
    algorithms: list[str],
) -> None:
    banner = sock.recv(256)
    text = banner.decode("utf-8", errors="replace").strip()
    evidence["banner"] = text
    algorithms.append("ssh_banner")
    lower = text.lower()
    if "openssh" in lower:
        algorithms.append("OpenSSH")
    if "dropbear" in lower:
        algorithms.append("Dropbear")
    kex_data = _try_ssh_kexinit(sock, timeout)
    evidence.update(kex_data)
    if kex_data.get("server_kex_algorithms"):
        merge_unique_algorithms(algorithms, kex_data["server_kex_algorithms"])
        merge_unique_algorithms(algorithms, kex_data.get("pq_hybrid_in_kexinit") or [])


def probe_ssh_client_capabilities(jump_host: str | None = None) -> dict[str, Any]:
    """Parse ``ssh -Q`` from the local client (inventory of client-supported algorithms)."""
    ssh_bin = shutil.which("ssh")
    host = jump_host or "localhost"
    evidence: dict[str, Any] = {"ssh_binary": ssh_bin, "capabilities_host": host}
    algorithms: list[str] = []
    if not ssh_bin:
        evidence["error"] = "ssh_not_on_path"
        return make_finding(
            host=host,
            surface="ssh",
            algorithms=["ssh_client_unknown"],
            evidence=evidence,
            collector="network.tls_ssh_probe",
            key=f"ssh-client:{host}",
            confidence=CONFIDENCE_BANNER,
        )
    for q in ("kex", "cipher", "mac", "key"):
        try:
            proc = subprocess.run(
                [ssh_bin, "-Q", q],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
            if lines:
                evidence[f"client_{q}"] = lines
                merge_unique_algorithms(algorithms, lines[:50])
        except (OSError, subprocess.TimeoutExpired) as exc:
            evidence[f"client_{q}_error"] = str(exc)
    merge_unique_algorithms(algorithms, pq_hybrid_tokens_from_names(algorithms))
    return make_finding(
        host=host,
        surface="ssh",
        algorithms=algorithms or ["ssh_client_capabilities"],
        evidence=evidence,
        collector="network.tls_ssh_probe",
        key=f"ssh-client:{host}",
        confidence=CONFIDENCE_STDLIB,
    )


def probe_ssh_banner(
    host: str,
    port: int = 22,
    timeout: float = 8.0,
    device_meta: dict[str, Any] | None = None,
    *,
    sock: Any | None = None,
) -> dict[str, Any]:
    algorithms: list[str] = []
    evidence: dict[str, Any] = {"port": port, "probe_method": "banner"}
    meta = device_meta or {}
    _meta_to_evidence(meta, evidence)
    try:
        if sock is not None:
            sock.settimeout(timeout)
            _probe_ssh_banner_on_socket(sock, timeout, evidence, algorithms)
        else:
            with socket.create_connection((host, port), timeout=timeout) as plain_sock:
                plain_sock.settimeout(timeout)
                _probe_ssh_banner_on_socket(plain_sock, timeout, evidence, algorithms)
    except Exception as exc:
        evidence["error"] = str(exc)
        merge_unique_algorithms(algorithms, ["ssh_probe_failed"])
    evidence["banner_only_fallback"] = True
    return make_finding(
        host=host,
        surface="ssh",
        algorithms=algorithms,
        evidence=evidence,
        collector="network.tls_ssh_probe",
        key=f"ssh:{host}:{port}",
        extra=_extra_from_meta(meta) or None,
        confidence=CONFIDENCE_BANNER,
    )


def _probe_ssh_direct(
    host: str,
    port: int,
    timeout: float,
    device_meta: dict[str, Any] | None,
    depth: str | None,
    *,
    sock: Any | None = None,
) -> dict[str, Any]:
    use_deep = resolve_probe_depth(depth, deep_tools_ok=_paramiko_importable()) == "deep"
    if use_deep and _paramiko_importable():
        try:
            finding = probe_ssh_paramiko(
                host, port, timeout=timeout, device_meta=device_meta, sock=sock
            )
            if finding.get("evidence", {}).get("error"):
                banner = probe_ssh_banner(
                    host, port, timeout=timeout, device_meta=device_meta, sock=sock
                )
                finding["evidence"]["paramiko_fallback"] = banner.get("evidence")
            return finding
        except Exception as exc:
            fb = probe_ssh_banner(
                host, port, timeout=timeout, device_meta=device_meta, sock=sock
            )
            fb["evidence"]["paramiko_fallback_reason"] = str(exc)
            return fb
    return probe_ssh_banner(host, port, timeout=timeout, device_meta=device_meta, sock=sock)


def probe_ssh(
    host: str,
    port: int = 22,
    timeout: float = 8.0,
    device_meta: dict[str, Any] | None = None,
    depth: str | None = None,
    *,
    jump_config: dict[str, Any] | None = None,
    via_jump: bool = False,
) -> dict[str, Any]:
    use_jump = bool(via_jump and jump_config)
    route = _jump_route_evidence(
        jump_config,
        host,
        port,
        via_jump=use_jump,
        jump_requested=bool(via_jump),
    )
    if use_jump:
        if not _paramiko_importable():
            finding = make_finding(
                host=host,
                surface="ssh",
                algorithms=["ssh_probe_failed"],
                evidence={
                    "port": port,
                    "error": "paramiko required for jump SSH probe",
                    "probe_method": "jump",
                },
                collector="network.tls_ssh_probe",
                key=f"ssh:{host}:{port}",
                extra=_extra_from_meta(device_meta or {}) or None,
                confidence=CONFIDENCE_BANNER,
            )
            _merge_route_evidence(finding, route)
            return finding
        try:
            with _jump_ssh_sock(jump_config, host, port, timeout=timeout) as (sock, _):
                finding = _probe_ssh_direct(
                    host, port, timeout, device_meta, depth, sock=sock
                )
        except Exception as exc:
            finding = make_finding(
                host=host,
                surface="ssh",
                algorithms=["ssh_probe_failed"],
                evidence={"port": port, "error": str(exc), "probe_method": "jump"},
                collector="network.tls_ssh_probe",
                key=f"ssh:{host}:{port}",
                extra=_extra_from_meta(device_meta or {}) or None,
                confidence=CONFIDENCE_BANNER,
            )
    else:
        finding = _probe_ssh_direct(host, port, timeout, device_meta, depth)
    _merge_route_evidence(finding, route)
    return finding


def _meta_from_target(t: dict[str, Any]) -> dict[str, Any]:
    return {
        "device": t.get("device"),
        "criticality": t.get("criticality"),
        "data_longevity": t.get("data_longevity"),
        "role": t.get("role"),
    }


def _target_depth(t: dict[str, Any], profile: dict[str, Any], cli_depth: str | None) -> str | None:
    if cli_depth in ("standard", "deep"):
        return cli_depth
    if isinstance(t, dict):
        if t.get("probe_depth") in ("standard", "deep"):
            return str(t["probe_depth"])
        if t.get("depth") in ("standard", "deep"):
            return str(t["depth"])
        nested = t.get("probes") if isinstance(t.get("probes"), dict) else {}
        if nested.get("depth") in ("standard", "deep"):
            return str(nested["depth"])
    probes = profile.get("probes") or {}
    if probes.get("depth") in ("standard", "deep"):
        return str(probes["depth"])
    if profile.get("probe_depth") in ("standard", "deep"):
        return str(profile["probe_depth"])
    return None


def _profile_timeout(profile: dict[str, Any], t: dict[str, Any] | None, default: float = 8.0) -> float:
    if isinstance(t, dict) and t.get("timeout") is not None:
        return float(t["timeout"])
    probes = profile.get("probes") or {}
    if probes.get("timeout") is not None:
        return float(probes["timeout"])
    if profile.get("probe_timeout") is not None:
        return float(profile["probe_timeout"])
    return default


def run_from_profile(
    profile: dict[str, Any],
    *,
    depth: str | None = None,
) -> list[dict[str, Any]]:
    jump_config = parse_jump_host(profile)
    jump_label = jump_host_label(jump_config)
    workers = profile_concurrency(profile)
    jobs: list[tuple[tuple[Any, ...], Callable[[], dict[str, Any]]]] = []

    jobs.append(
        (
            (0, "ssh-client"),
            lambda: probe_ssh_client_capabilities(jump_label),
        )
    )

    for idx, t in enumerate(profile.get("tls_targets") or []):
        if isinstance(t, str):
            host, _, port_s = t.partition(":")
            td: dict[str, Any] = {}
            port = int(port_s or 443)
            via = target_via_jump(td, profile)
            jc = resolve_jump_for_target(td, profile)

            def _tls_job(
                h: str = host,
                p: int = port,
                meta: dict[str, Any] | None = None,
                td_local: dict[str, Any] = td,
                jc_local: dict[str, Any] | None = jc,
                via_flag: bool = via,
            ) -> dict[str, Any]:
                return probe_tls(
                    h,
                    p,
                    timeout=_profile_timeout(profile, td_local),
                    depth=_target_depth(td_local, profile, depth),
                    profile=profile,
                    jump_config=jc_local,
                    via_jump=via_flag,
                )

            jobs.append(((1, idx, host, port), _tls_job))
        else:
            thost = str(t.get("host"))
            tport = int(t.get("port") or 443)
            via = target_via_jump(t, profile)
            jc = resolve_jump_for_target(t, profile)
            meta = _meta_from_target(t)
            sni = t.get("sni")

            def _tls_job_dict(
                h: str = thost,
                p: int = tport,
                sni_val: Any = sni,
                meta_local: dict[str, Any] = meta,
                t_local: dict[str, Any] = t,
                via_local: bool = via,
                jc_local: dict[str, Any] | None = jc,
            ) -> dict[str, Any]:
                return probe_tls(
                    h,
                    p,
                    sni=sni_val,
                    device_meta=meta_local,
                    timeout=_profile_timeout(profile, t_local),
                    depth=_target_depth(t_local, profile, depth),
                    profile=profile,
                    jump_config=jc_local,
                    via_jump=via_local,
                )

            jobs.append(((1, idx, thost, tport), _tls_job_dict))

    for idx, t in enumerate(profile.get("ssh_targets") or []):
        if isinstance(t, str):
            host, _, port_s = t.partition(":")
            td_ssh: dict[str, Any] = {}
            port = int(port_s or 22)
            via = target_via_jump(td_ssh, profile)
            jc = resolve_jump_for_target(td_ssh, profile)

            def _ssh_job(
                h: str = host,
                p: int = port,
                td_local: dict[str, Any] = td_ssh,
                via_local: bool = via,
                jc_local: dict[str, Any] | None = jc,
            ) -> dict[str, Any]:
                return probe_ssh(
                    h,
                    p,
                    timeout=_profile_timeout(profile, td_local),
                    depth=_target_depth(td_local, profile, depth),
                    jump_config=jc_local,
                    via_jump=via_local,
                )

            jobs.append(((2, idx, host, port), _ssh_job))
        else:
            thost = str(t.get("host"))
            tport = int(t.get("port") or 22)
            via = target_via_jump(t, profile)
            jc = resolve_jump_for_target(t, profile)

            def _ssh_job_dict(
                h: str = thost,
                p: int = tport,
                t_local: dict[str, Any] = t,
                via_local: bool = via,
                jc_local: dict[str, Any] | None = jc,
            ) -> dict[str, Any]:
                return probe_ssh(
                    h,
                    p,
                    device_meta=_meta_from_target(t_local),
                    timeout=_profile_timeout(profile, t_local),
                    depth=_target_depth(t_local, profile, depth),
                    jump_config=jc_local,
                    via_jump=via_local,
                )

            jobs.append(((2, idx, thost, tport), _ssh_job_dict))

    if len(jobs) <= 1 or workers == 1:
        results = [fn() for _, fn in sorted(jobs, key=lambda row: row[0])]
    else:
        ordered: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = {pool.submit(fn): sort_key for sort_key, fn in jobs}
            for fut in as_completed(future_map):
                ordered.append((future_map[fut], fut.result()))
        ordered.sort(key=lambda row: row[0])
        results = [finding for _, finding in ordered]
    out: list[dict[str, Any]] = []
    for f in results:
        out.append(f)
        if f.get("surface") == "tls":
            out.extend(chain_findings(f))
    out.extend(run_ike_probes(profile))
    return out


IKE_PROBE_FLAG = "ike_active_probe"
_IKE_SCAN_SA = re.compile(r"SA=\(([^)]*)\)")


def parse_ike_scan(text: str) -> dict[str, Any]:
    """Accepted transforms from ``ike-scan`` output (responder answers only; no keying material)."""
    tokens: list[str] = []
    sas: list[str] = []
    for m in _IKE_SCAN_SA.finditer(text or ""):
        sa = m.group(1)
        sas.append(sa)
        kv = dict(re.findall(r"(\w+)=([^\s,)]+)", sa))
        enc = (kv.get("Enc") or kv.get("Encr") or "").lower()
        if enc.startswith("aes") and kv.get("KeyLength"):
            tokens.append("AES-" + kv["KeyLength"])
        group = kv.get("Group") or kv.get("DH_Group") or ""
        g = re.match(r"(\d+)", group)
        if g:
            tokens.extend(artifacts.ike_proposal_tokens("dh" + g.group(1)))
        tokens.extend(artifacts.ike_proposal_tokens(sa.replace("=", " ").replace(",", " ")))
    handshake = bool(re.search(r"Main Mode Handshake returned|Aggressive Mode Handshake returned", text or ""))
    ikev2 = bool(re.search(r"IKEv2 SA_INIT Handshake returned", text or ""))
    if handshake:
        tokens.append("IKEv1")
    if re.search(r"Aggressive Mode Handshake returned", text or ""):
        tokens.append("ike_aggressive_mode")
    return {"tokens": list(dict.fromkeys(tokens)), "sas": sas[:10], "ikev1": handshake, "ikev2": ikev2}


def ike_probe_enabled(profile: dict[str, Any]) -> bool:
    checklist = ((profile.get("authorization") or {}).get("checklist") or {})
    return checklist.get(IKE_PROBE_FLAG) is True


def run_ike_probes(
    profile: dict[str, Any],
    *,
    runner: Callable[[list[str]], str] | None = None,
    which: Callable[[str], str | None] = shutil.which,
) -> list[dict[str, Any]]:
    """Opt-in ``ike-scan`` against devices with ``probes.ike: true`` when authorization allows it."""
    targets = [t for t in (profile.get("ike_targets") or []) if isinstance(t, dict) and t.get("host")]
    if not targets or not ike_probe_enabled(profile) or not which("ike-scan"):
        return []

    def _default_runner(cmd: list[str]) -> str:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
            return (proc.stdout or "") + (proc.stderr or "")
        except (OSError, subprocess.SubprocessError) as exc:
            return f"ike-scan error: {exc}"

    run = runner or _default_runner
    out: list[dict[str, Any]] = []
    for t in targets[:50]:
        host = str(t["host"])
        raw = run(["ike-scan", "-M", host]) + "\n" + run(["ike-scan", "--ikev2", "-M", host])
        parsed = parse_ike_scan(raw)
        algs = ["IKE", "ike-scan", *parsed["tokens"]]
        if not parsed["sas"] and not parsed["ikev2"]:
            algs.append("ike_no_response")
        out.append(
            make_finding(
                host=host,
                surface="ike",
                algorithms=algs,
                evidence={"source": "ike-scan", "accepted_sas": parsed["sas"], "ikev1": parsed["ikev1"],
                          "ikev2": parsed["ikev2"], "device": t.get("device")},
                collector="network.ike_scan",
                key=f"ike-scan-{host}",
                confidence=CONFIDENCE_DEEP if parsed["sas"] else CONFIDENCE_BANNER,
                extra={"device": t.get("device"), "criticality": t.get("criticality"), "role": t.get("role")},
            )
        )
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="TLS/SSH discovery probes")
    p.add_argument("--profile", help="customer profile or targets YAML")
    p.add_argument("--host", help="single TLS host")
    p.add_argument("--port", type=int, default=443)
    p.add_argument("--ssh-host", help="single SSH host")
    p.add_argument("--ssh-port", type=int, default=22)
    p.add_argument("--depth", choices=("standard", "deep"), help="probe depth (default: deep if tools present)")
    p.add_argument("-o", "--output", required=True)
    args = p.parse_args(argv)
    findings: list[dict[str, Any]] = []
    if args.profile:
        from pqdisco.profile import load_customer_profile

        profile = load_customer_profile(Path(args.profile))
        findings.extend(run_from_profile(profile, depth=args.depth))
    if args.host:
        findings.append(probe_tls(args.host, args.port, depth=args.depth))
    if args.ssh_host:
        findings.append(probe_ssh(args.ssh_host, args.ssh_port, depth=args.depth))
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(dumps_jsonl(findings), encoding="utf-8")
    print(f"Wrote {len(findings)} findings to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())