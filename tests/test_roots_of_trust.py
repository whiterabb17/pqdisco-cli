"""Phase 2: chains, trust anchors, Secure Boot / TPM, root rules, vendor RoT, PKI readiness exports."""

from __future__ import annotations

import base64
import struct
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from pqdisco import certinfo
from pqdisco.paths import collectors_dir, rules_dir
from pqdisco.schema import make_finding
from pqdisco.score import load_rules, score_findings

for sub in ("network", "unix", "vendor", "cloud/azure"):
    sys.path.insert(0, str(collectors_dir() / sub))

import collect_azure_posture as az  # noqa: E402
import collect_host_crypto as unix  # noqa: E402
import fingerprint_vendors as fv  # noqa: E402
import tls_ssh_probe as probe  # noqa: E402

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject: str, issuer: str, key, signer, *, ca: bool) -> x509.Certificate:
    b = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return b.sign(signer, hashes.SHA256())


@pytest.fixture(scope="module")
def pki():
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    int_key = ec.generate_private_key(ec.SECP384R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    root = _cert("Acme Root", "Acme Root", root_key, root_key, ca=True)
    inter = _cert("Acme Issuing", "Acme Root", int_key, root_key, ca=True)
    leaf = _cert("www.acme.test", "Acme Issuing", leaf_key, int_key, ca=False)
    der = lambda c: c.public_bytes(serialization.Encoding.DER)  # noqa: E731
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    return {"root": der(root), "inter": der(inter), "leaf": der(leaf), "root_pem": pem(root), "inter_pem": pem(inter),
            "leaf_pem": pem(leaf)}


# --- certinfo ----------------------------------------------------------------


def test_describe_chain_roles_and_tokens(pki) -> None:
    chain = certinfo.describe_chain([pki["leaf"], pki["inter"], pki["root"]])
    assert [c["role"] for c in chain] == ["leaf", "intermediate", "root"]
    assert certinfo.key_token(chain[0]) == "P-256"
    assert certinfo.key_token(chain[1]) == "P-384"
    root = chain[2]
    assert root["key_algorithm"] == "RSA" and root["key_size"] == 2048 and root["self_signed"] and root["is_ca"]
    assert certinfo.cert_tokens(root)[0] == "RSA-2048"
    assert "sha256WithRSAEncryption" in certinfo.cert_tokens(root)


def test_self_signed_non_ca_file_is_not_a_root(pki) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    c = _cert("appliance", "appliance", key, key, ca=False)
    d = certinfo.describe_der(c.public_bytes(serialization.Encoding.DER))
    assert certinfo.cert_role(d) == "self_signed_leaf"
    assert certinfo.cert_role(d, position=1) == "root"


def test_split_pem_bundle(pki) -> None:
    bundle = pki["root_pem"] + b"\n# comment\n" + pki["inter_pem"]
    ders = certinfo.split_pem_bundle(bundle)
    assert ders == [pki["root"], pki["inter"]]
    assert certinfo.load_cert_blobs(pki["leaf"]) == [pki["leaf"]]


def test_openssl_text_fallback_parser() -> None:
    text = """Certificate:
    Data:
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: CN=Corp Root
        Subject: CN=Corp Root
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE
            X509v3 Extended Key Usage:
                Code Signing
"""
    d = certinfo.describe_openssl_text(text)
    assert d["key_algorithm"] == "RSA" and d["key_size"] == 2048
    assert d["is_ca"] and d["self_signed"] and d["code_signing"]
    assert certinfo.cert_role(d) == "root"


@pytest.mark.parametrize("pka, expected", [
    ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128S"),
    ("ML-DSA-65", "ML-DSA-65"),
    ("dsaEncryption", "DSA"),
])
def test_openssl_text_fallback_pq_signatures_not_classical_dsa(pka: str, expected: str) -> None:
    d = certinfo.describe_openssl_text(f"Subject Public Key Info:\n    Public Key Algorithm: {pka}\n")
    assert d["key_algorithm"] == expected


def _efi_list(sig_type: str, entries: list[bytes]) -> bytes:
    size = 16 + max(len(e) for e in entries)
    body = b"".join(uuid.uuid4().bytes_le + e.ljust(size - 16, b"\0") for e in entries)
    return uuid.UUID(sig_type).bytes_le + struct.pack("<III", 28 + len(body), 0, size) + body


def test_parse_efi_signature_lists(pki) -> None:
    data = _efi_list(certinfo.EFI_CERT_X509_GUID, [pki["root"]]) + _efi_list(
        certinfo.EFI_CERT_SHA256_GUID, [b"\x11" * 32, b"\x22" * 32]
    )
    entries = certinfo.parse_efi_signature_lists(data)
    assert [e["type"] for e in entries] == ["x509", "sha256", "sha256"]
    assert entries[0]["der"] == pki["root"]
    assert certinfo.parse_efi_signature_lists(b"\x00" * 10) == []


def test_ms_ca_rotation_status() -> None:
    assert certinfo.ms_ca_rotation_status(["CN=Windows UEFI CA 2023, O=Microsoft"]) == "2023_present"
    assert certinfo.ms_ca_rotation_status(["CN=Microsoft Windows Production PCA 2011"]) == "2011_only"
    assert certinfo.ms_ca_rotation_status(["CN=OEM PK"]) == "unknown"


# --- network probe ------------------------------------------------------------


class _Sock:
    def __init__(self, chain=None, sslobj=None, leaf=b"leaf"):
        if chain is not None:
            self.get_unverified_chain = lambda: chain
        self._sslobj = sslobj
        self._leaf = leaf

    def getpeercert(self, binary_form=False):
        return self._leaf


def test_peer_chain_der_paths(pki) -> None:
    ders, src = probe.peer_chain_der(_Sock(chain=[pki["leaf"], pki["root"]]))
    assert src == "unverified_chain" and ders == [pki["leaf"], pki["root"]]

    class _Cert:
        def __init__(self, d):
            self.d = d

        def public_bytes(self, enc):
            return self.d

    class _Obj:
        def get_unverified_chain(self):
            return [_Cert(pki["leaf"]), _Cert(pki["inter"])]

    ders, src = probe.peer_chain_der(_Sock(sslobj=_Obj()))
    assert src == "unverified_chain" and ders == [pki["leaf"], pki["inter"]]
    ders, src = probe.peer_chain_der(_Sock(leaf=pki["leaf"]))
    assert src == "leaf_only" and ders == [pki["leaf"]]


def test_chain_findings_emit_roles(pki) -> None:
    ev: dict = {"port": 443}
    probe._attach_chain(ev, [pki["leaf"], pki["inter"], pki["root"]], "unverified_chain")
    tls = make_finding(host="web1", surface="tls", algorithms=["TLSv1.3"], evidence=ev, collector="probe", key="web1:443")
    out = probe.chain_findings(tls)
    assert [f["evidence"]["cert_role"] for f in out] == ["leaf", "intermediate", "root"]
    assert all(f["surface"] == "x509_chain" for f in out)
    assert out[2]["algorithms"][0] == "RSA-2048"
    assert len({f["asset_id"] for f in out}) == 3


def test_testssl_chain_rows(pki) -> None:
    payload = {
        "scanResult": [
            {"id": "protocols", "finding": "TLS 1.2 offered, TLS 1.3 offered"},
            {"id": "cert_signatureAlgorithm <hostCert#1>", "finding": "SHA256 with RSA"},
            {"id": "cert_keySize <hostCert#1>", "finding": "EC 256 bits"},
            {"id": "cert <hostCert#1>", "finding": pki["leaf_pem"].decode()},
            {"id": "intermediate_cert <#1>", "finding": pki["inter_pem"].decode()},
        ]
    }
    _, ev = probe.parse_testssl_json(payload)
    assert ev["testssl_cert_signatureAlgorithm"] == "SHA256 with RSA"
    assert ev["cert_chain_source"] == "testssl"
    assert [c["role"] for c in ev["cert_chain"]] == ["leaf", "intermediate"]


# --- scoring: root rules ------------------------------------------------------


@pytest.fixture(scope="module")
def rules():
    return load_rules(rules_dir())


def _score(rules, f):
    return score_findings([f], rules)[0][0]


def test_root_rsa_2048_gets_root_context(rules) -> None:
    f = make_finding(host="h", surface="x509_chain", algorithms=["RSA-2048", "sha256WithRSAEncryption"],
                     evidence={"cert_role": "root", "key_algorithm": "RSA", "key_size": 2048}, collector="c")
    s = _score(rules, f)
    assert s["posture"] == "remove"
    assert s["matched_rules"][0] == "root:root_rsa_below_3072"
    assert "new hierarchy" in s["next_action"]
    assert s["root_context"]["role"] == "root"


def test_leaf_has_no_root_context(rules) -> None:
    f = make_finding(host="h", surface="x509_chain", algorithms=["RSA-2048"],
                     evidence={"cert_role": "leaf", "key_algorithm": "RSA"}, collector="c")
    assert "root_context" not in _score(rules, f)


def test_root_p384_interim_and_pq(rules) -> None:
    f = make_finding(host="h", surface="cert", algorithms=["P-384", "ecdsa-with-SHA384"],
                     evidence={"cert_role": "trust_anchor", "key_algorithm": "EC"}, collector="c")
    s = _score(rules, f)
    assert s["posture"] == "interim_cnsa1" and s["root_context"]["rule"] == "root_ecc_p384"
    f2 = make_finding(host="h", surface="cert", algorithms=["ML-DSA-65"], evidence={"cert_role": "root"}, collector="c")
    assert _score(rules, f2)["root_context"]["rule"] == "root_pq"


# --- vendor roots of trust ----------------------------------------------------


def _vendor(rules, **entry):
    table = (rules.get("unsupported") or {}).get("rot_hardware") or {}
    from unittest.mock import patch

    with patch("fingerprint_vendors._probe_live", return_value=({}, False)):
        return fv.assess_vendor({"host": "fw.example", **entry}, rules.get("vendor") or {}, table)


def test_cisco_new_platform_is_pqc_and_rule_needs_cisco(rules) -> None:
    f = _vendor(rules, name="cisco", product="Secure Firewall 1230", version="7.7")
    assert "rot:cisco:pqc" in f["algorithms"] and "pre-2025" not in f["algorithms"]
    other = make_finding(host="x", surface="vendor", algorithms=["pre-2025"], collector="c")
    assert "unsupported_equipment" not in _score(rules, other)


def test_sophos_fortinet_unifi_rot(rules) -> None:
    assert "rot:sophos:legacy" in _vendor(rules, name="sophos", product="XG", version="19")["algorithms"]
    assert "rot:sophos:verify" in _vendor(rules, name="sophos", product="XGS", version="21")["algorithms"]
    forti = _score(rules, _vendor(rules, name="fortinet", product="FortiGate 100F"))
    assert "fortinet_rot_unverified" in forti["unsupported_equipment"]["matched_ids"]
    assert "rot:unifi:no_pqc" in _vendor(rules, name="unifi", product="udm-pro")["algorithms"]


# --- Linux trust store / Secure Boot / TPM ------------------------------------


def test_unix_inventory_summarizes_public_and_itemizes_custom(tmp_path, pki) -> None:
    bundle = tmp_path / "ca-certificates.crt"
    bundle.write_bytes(pki["root_pem"] + pki["inter_pem"])
    anchor_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    corp = _cert("Corp Root", "Corp Root", anchor_key, anchor_key, ca=True).public_bytes(serialization.Encoding.PEM)
    anchor = tmp_path / "corp-root.crt"
    anchor.write_bytes(corp)
    dup = tmp_path / "dup.pem"
    dup.write_bytes(pki["root_pem"])
    server = tmp_path / "server.pem"
    server.write_bytes(pki["leaf_pem"])
    out = unix.inventory_cert_files(
        "lx1", public_files=[str(bundle)], custom_anchor_files=[str(anchor)], other_files=[str(dup), str(server)]
    )
    certs = [f for f in out if f["surface"] == "cert"]
    assert sorted(f["evidence"]["cert_role"] for f in certs) == ["leaf", "trust_anchor"]
    summary = next(f for f in out if f["surface"] == "trust_store")
    assert summary["evidence"]["public_anchor_count"] == 2
    assert summary["evidence"]["custom_anchor_count"] == 1
    assert summary["evidence"]["public_by_key"] == {"P-384": 1, "RSA-2048": 1}
    assert summary["algorithms"] == ["trust_store_inventory"]


def test_unix_secure_boot_from_efivars(tmp_path, pki) -> None:
    efivars = tmp_path / "efivars"
    efivars.mkdir()
    attrs = b"\x07\x00\x00\x00"
    (efivars / f"SecureBoot-{unix.EFI_GLOBAL}").write_bytes(attrs + b"\x01")
    (efivars / f"db-{unix.EFI_IMAGE_SECURITY_DB}").write_bytes(
        attrs + _efi_list(certinfo.EFI_CERT_X509_GUID, [pki["root"]])
    )
    out = unix.secure_boot_findings("lx1", str(efivars))
    assert len(out) == 1
    ev = out[0]["evidence"]
    assert ev["secure_boot_enabled"] is True and ev["cert_role"] == "secure_boot"
    assert ev["anchors"][0]["var"] == "db"
    assert out[0]["algorithms"] == ["RSA-2048"]
    assert unix.secure_boot_findings("lx1", str(tmp_path / "missing")) == []


def test_parse_tpm2_readpublic() -> None:
    rsa_text = "name: 000b...\nname-alg:\n  value: sha256\ntype:\n  value: rsa\n  raw: 0x1\nbits: 2048\n"
    assert unix.parse_tpm2_readpublic(rsa_text) == {"key_type": "rsa", "key_size": 2048}
    ecc_text = "type:\n  value: ecc\ncurve-id:\n  value: NIST_P256\n"
    assert unix.parse_tpm2_readpublic(ecc_text)["curve"] == "NIST_P256"


# --- Azure Key Vault ----------------------------------------------------------


def test_keyvault_ec_curve_and_cert_policy(pki) -> None:
    parsed = az.parse_keyvault_key_item({"kid": "https://v/keys/k1/1", "kty": "EC-HSM", "key": {"crv": "P-256"}})
    assert "P-256" in az.keyvault_key_algorithms(parsed)
    detail = {
        "policy": {
            "keyProperties": {"keyType": "RSA", "keySize": 2048, "exportable": False},
            "x509CertificateProperties": {"subject": "CN=Acme Root", "ekus": ["1.3.6.1.5.5.7.3.1"]},
            "issuerParameters": {"name": "Self"},
        },
        "cer": base64.b64encode(pki["root"]).decode(),
    }
    cert = az.parse_keyvault_certificate({"id": "https://v/certificates/root", "attributes": {}}, detail)
    assert cert["policy"]["key_size"] == 2048 and cert["policy"]["issuer"] == "Self"
    assert cert["x509"]["role"] == "root"
    algs = az.certificate_expiry_algorithms(cert)
    assert "RSA-2048" in algs and "sha256WithRSAEncryption" in algs
