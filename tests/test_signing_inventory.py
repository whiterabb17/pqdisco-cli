"""Phase 3: SSH/PGP key parsing, header-only artifact scan, Authenticode grouping, PQ capability,
package signing, AD CS/Entra signing, signing scoring context and the re-issue plan export."""

from __future__ import annotations

import base64
import json
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pqdisco import artifacts
from pqdisco.paths import collectors_dir, rules_dir
from pqdisco.schema import make_finding
from pqdisco.score import load_rules, score_findings

for sub in ("unix", "cloud/azure"):
    sys.path.insert(0, str(collectors_dir() / sub))

import collect_azure_posture as az  # noqa: E402
import collect_host_crypto as unix  # noqa: E402

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _ssh_line(key) -> str:
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def _code_signing_cert(bits: int = 2048) -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Acme Code Signing")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Acme Issuing")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + timedelta(days=365))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER), cert.public_bytes(serialization.Encoding.PEM)


def _mpi(n: int) -> bytes:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return struct.pack(">H", n.bit_length()) + raw


def _pgp_packet(tag: int, body: bytes) -> bytes:
    assert len(body) < 8384
    if len(body) < 192:
        return bytes([0xC0 | tag, len(body)]) + body
    n = len(body) - 192
    return bytes([0xC0 | tag, (n >> 8) + 192, n & 0xFF]) + body


def _pgp_rsa_key(bits: int, uid: str = "Repo Signing <repo@example.test>") -> bytes:
    pub = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key().public_numbers()
    body = b"\x04" + struct.pack(">I", 1_700_000_000) + b"\x01" + _mpi(pub.n) + _mpi(pub.e)
    return _pgp_packet(6, body) + _pgp_packet(13, uid.encode())


def _armor(data: bytes) -> bytes:
    b64 = base64.b64encode(data).decode()
    lines = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{lines}\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n".encode()


@pytest.fixture(scope="module")
def rules():
    return load_rules(rules_dir())


# --- SSH ----------------------------------------------------------------------


def test_ssh_pubkey_sizes() -> None:
    rsa_line = _ssh_line(rsa.generate_private_key(public_exponent=65537, key_size=3072))
    ed_line = _ssh_line(ed25519.Ed25519PrivateKey.generate())
    ec_line = _ssh_line(ec.generate_private_key(ec.SECP384R1()))
    keys = artifacts.parse_ssh_pubkeys("\n".join([rsa_line + " admin@host", ed_line, "# c", ec_line]))
    assert [k["token"] for k in keys] == ["RSA-3072", "Ed25519", "P-384"]
    assert artifacts.ssh_key_tokens(keys[0]) == ["ssh-rsa", "RSA-3072"]
    assert keys[0]["sha256"].startswith("SHA256:")


def test_unix_ssh_pubkey_findings(tmp_path) -> None:
    ak = tmp_path / "authorized_keys"
    ak.write_text(
        'from="10.0.0.0/8" ' + _ssh_line(rsa.generate_private_key(public_exponent=65537, key_size=2048)) + "\n"
        + _ssh_line(ed25519.Ed25519PrivateKey.generate()) + "\n",
        encoding="utf-8",
    )
    out = unix.ssh_pubkey_findings("lx1", [str(ak)])
    assert [f["algorithms"] for f in out] == [["ssh-rsa", "RSA-2048"], ["ssh-ed25519", "Ed25519"]]
    assert all(f["evidence"]["authorized_key"] for f in out)
    assert len({f["asset_id"] for f in out}) == 2


# --- PGP ----------------------------------------------------------------------


def test_pgp_rsa_key_armored_and_binary() -> None:
    raw = _pgp_rsa_key(2048)
    for data in (raw, _armor(raw)):
        keys = artifacts.pgp_key_info(data)
        assert len(keys) == 1
        k = keys[0]
        assert k["pgp_algorithm"] == "RSA" and k["key_size"] == 2048 and k["token"] == "RSA-2048"
        assert k["uid"].startswith("Repo Signing") and len(k["fingerprint"]) == 40


def test_pgp_eddsa_key() -> None:
    oid = bytes.fromhex("2b06010401da470f01")
    body = b"\x04" + struct.pack(">I", 1) + bytes([22, len(oid)]) + oid + _mpi(int("40" + "11" * 32, 16))
    k = artifacts.pgp_key_info(_pgp_packet(6, body))[0]
    assert k["curve"] == "Ed25519" and k["token"] == "Ed25519"


def test_package_signing_findings(tmp_path) -> None:
    keyring = tmp_path / "vendor.asc"
    keyring.write_bytes(_armor(_pgp_rsa_key(4096, "Vendor Archive")))
    rpm_key = _armor(_pgp_rsa_key(2048, "Fedora")).decode()

    def runner(cmd):
        if cmd[:3] == ["rpm", "-q", "gpg-pubkey"]:
            return "gpg-pubkey-abcd1234-5f000000\n"
        if cmd[:2] == ["rpm", "-qi"]:
            return "Name        : gpg-pubkey\nDescription :\n" + rpm_key
        return ""

    out = unix.package_signing_findings("lx1", runner=runner, keyring_globs=(str(tmp_path / "*.asc"),))
    algs = sorted(f["algorithms"][0] for f in out)
    assert algs == ["RSA-2048", "RSA-4096"]
    assert all(f["evidence"]["signing_kind"] == "package_signing" for f in out)


# --- header-only artifact scan -----------------------------------------------


def test_classify_and_scan_never_exports_private_key(tmp_path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    enc_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(b"pw"))
    der, pem = _code_signing_cert()
    (tmp_path / "server.key").write_bytes(pem_key)
    (tmp_path / "enc.key").write_bytes(enc_key)
    (tmp_path / "signer.crt").write_bytes(pem)
    (tmp_path / "combined.pem").write_bytes(pem + pem_key)
    (tmp_path / "store.pfx").write_bytes(b"\x30\x82\x01\x00\x02\x01\x03")
    (tmp_path / "id.pub").write_text(_ssh_line(ed25519.Ed25519PrivateKey.generate()), encoding="utf-8")
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    (tmp_path / "api.pub.pem").write_bytes(pub)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "req")]))
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    (tmp_path / "req.csr").write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "notes.txt").write_text("hello", encoding="utf-8")

    out = artifacts.scan_paths("ws1", [str(tmp_path)], authenticode=lambda files: [])
    blob = json.dumps(out)
    secret_line = pem_key.decode().splitlines()[1]
    assert secret_line not in blob
    by_path = {}
    for f in out:
        by_path.setdefault(Path(f["evidence"]["path"]).name, []).append(f)
    assert by_path["server.key"][0]["algorithms"] == ["private_key_file", "RSA", "private_key_unencrypted"]
    assert "private_key_encrypted" in by_path["enc.key"][0]["algorithms"]
    signers = [f for f in out if f["evidence"].get("signing_kind") == "code_signing"]
    assert len(signers) == 1  # same cert in signer.crt and combined.pem is one asset
    signer = signers[0]
    assert signer["algorithms"][0] == "RSA-2048"
    locations = {Path(p).name for p in [signer["evidence"]["path"], *signer["evidence"].get("also_at", [])]}
    assert locations == {"signer.crt", "combined.pem"}
    assert signer["evidence"]["contains_private_key"] is True
    assert by_path["store.pfx"][0]["algorithms"] == ["pkcs12_container"]
    assert by_path["id.pub"][0]["algorithms"] == ["ssh-ed25519", "Ed25519"]
    assert by_path["api.pub.pem"][0]["algorithms"][0] == "RSA-2048"
    assert by_path["req.csr"][0]["algorithms"][0] == "P-256"
    assert "notes.txt" not in by_path


def test_authenticode_grouped_by_signer(tmp_path) -> None:
    der, _ = _code_signing_cert()
    for n in ("a.exe", "b.dll", "c.ps1"):
        (tmp_path / n).write_bytes(b"MZ" + b"\0" * 10)
    b64 = base64.b64encode(der).decode()

    def runner(files):
        assert len(files) == 3
        return [
            {"path": files[0], "status": "Valid", "der": b64, "timestamped": True},
            {"path": files[1], "status": "Valid", "der": b64, "timestamped": False},
            {"path": files[2], "status": "NotSigned", "der": None},
        ]

    out = artifacts.scan_paths("ws1", [str(tmp_path)], authenticode=runner)
    signer = next(f for f in out if f["evidence"].get("cert_role") == "code_signing")
    assert signer["evidence"]["file_count"] == 2 and signer["evidence"]["timestamped_count"] == 1
    assert signer["evidence"]["signing_kind"] == "authenticode"
    unsigned = next(f for f in out if f["algorithms"] == ["authenticode_unsigned"])
    assert unsigned["evidence"]["unsigned_count"] == 1


def test_run_artifact_scan_writes_raw(tmp_path) -> None:
    from pqdisco.run_collectors import run_artifact_scan

    src = tmp_path / "certs"
    src.mkdir()
    (src / "signer.crt").write_bytes(_code_signing_cert()[1])
    raw = tmp_path / "raw"
    raw.mkdir()
    out = run_artifact_scan({"scan_paths": [str(src)]}, raw, customer_id="acme")
    assert out is not None and out.name.startswith("artifact_scan")
    assert "RSA-2048" in out.read_text(encoding="utf-8")
    assert run_artifact_scan({"scan_paths": []}, raw) is None


# --- PQ signature availability -----------------------------------------------

OPENSSL_SIGS = """  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default
  { 2.16.840.1.101.3.4.3.17, id-ml-dsa-44, ML-DSA-44, MLDSA44 } @ default
  { 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65 } @ default
  { 2.16.840.1.101.3.4.3.20, id-slh-dsa-sha2-128s, SLH-DSA-SHA2-128s } @ default
"""
OPENSSL_KEMS = """  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
  X25519MLKEM768 @ default
"""


def test_openssl_pq_capability(rules) -> None:
    assert artifacts.parse_openssl_alg_list(OPENSSL_SIGS) == ["ML-DSA-44", "ML-DSA-65", "SLH-DSA"]
    findings: list = []

    def runner(cmd):
        return OPENSSL_SIGS if "-signature-algorithms" in cmd else OPENSSL_KEMS

    unix._openssl_pq_capability("lx1", findings, runner=runner)
    f = findings[0]
    assert f["evidence"]["pq_kem_algorithms"] == ["ML-KEM-768", "X25519MLKEM768"]
    assert "ML-DSA-65" in f["algorithms"]
    assert score_findings([f], rules)[0][0]["posture"] in ("target_cnsa2", "pq_hybrid")
    none: list = []
    unix._openssl_pq_capability("lx1", none, runner=lambda c: "  { 1.2.840.113549.1.1.1, RSA } @ default\n")
    assert "openssl_no_pq_algorithms" in none[0]["algorithms"]


# --- scoring: signing context -------------------------------------------------


def _score(rules, f):
    return score_findings([f], rules)[0][0]


def test_root_context_wins_over_signing(rules) -> None:
    f = make_finding(host="h", surface="cert", algorithms=["RSA-2048"],
                     evidence={"cert_role": "root", "key_algorithm": "RSA", "signing_kind": "code_signing"},
                     collector="c")
    s = _score(rules, f)
    assert s["matched_rules"][0] == "root:root_rsa_below_3072" and "signing_context" not in s


def test_pq_code_signing_keeps_target_posture(rules) -> None:
    f = make_finding(host="h", surface="cert", algorithms=["ML-DSA-65"], evidence={"signing_kind": "code_signing"},
                     collector="c")
    s = _score(rules, f)
    assert s["posture"] == "target_cnsa2" and not any(m.startswith("signing:") for m in s["matched_rules"])


# --- Entra --------------------------------------------------------------------


def test_entra_saml_signing_and_federation() -> None:
    der, _ = _code_signing_cert(2048)
    entity = {
        "id": "sp1",
        "displayName": "Salesforce SSO",
        "preferredSingleSignOnMode": "saml",
        "preferredTokenSigningKeyThumbprint": "AB12",
        "keyCredentials": [{"type": "AsymmetricX509Cert", "usage": "Sign", "key": base64.b64encode(der).decode(),
                            "endDateTime": "2030-01-01T00:00:00Z"}],
    }
    fed = [{"name": "gh", "issuer": "https://token.actions.githubusercontent.com", "subject": "repo:acme/x:ref",
            "audiences": ["api://AzureADTokenExchange"], "id": "ignored"}]
    inv = az.parse_entra_credential_inventory(entity, entity_type="service_principal", federated=fed)
    kc = inv["key_credentials"][0]
    assert "key" not in kc and kc["x509"]["key_size"] == 2048
    assert inv["federated_credentials"] == [{k: fed[0][k] for k in ("name", "issuer", "subject", "audiences")}]
    algs = az.entra_credential_algorithms(inv)
    assert {"saml_token_signing", "EntraFederatedCredential", "RSA-2048", "sha256WithRSAEncryption"} <= set(algs)
    findings: list = []
    az._emit_entra_credential_finding(findings, inventory=inv, collector="azure.entra", source="t")
    assert findings[0]["evidence"]["signing_kind"] == "token_signing"


def test_entra_jwks_signing_keys() -> None:
    der, _ = _code_signing_cert(2048)
    n = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers().n
    n_b64 = base64.urlsafe_b64encode(n.to_bytes(256, "big")).decode().rstrip("=")
    jwks = {"keys": [{"kid": "k1", "kty": "RSA", "use": "sig", "n": n_b64, "e": "AQAB",
                      "x5c": [base64.b64encode(der).decode()]}]}
    seen = []

    def fetch(url):
        seen.append(url)
        return jwks

    findings: list = []
    az.collect_entra_signing_keys(findings, "11111111-2222-3333-4444-555555555555", fetch=fetch)
    assert seen == ["https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/discovery/v2.0/keys"]
    f = findings[0]
    assert {"RS256", "RSA-2048"} <= set(f["algorithms"])
    assert f["evidence"]["vendor_managed"] and f["evidence"]["keys"][0]["x509"]["key_size"] == 2048
    az.collect_entra_signing_keys(findings, "bad tenant/../x", fetch=fetch)
    assert len(seen) == 1


def test_keyvault_code_signing_policy_flag(monkeypatch) -> None:
    der, _ = _code_signing_cert(2048)
    parsed = az.parse_keyvault_certificate(
        {"id": "https://v/certificates/sign"},
        {"cer": base64.b64encode(der).decode(), "policy": {"x509CertificateProperties": {"ekus": []}}},
    )
    assert parsed["x509"]["code_signing"] is True
