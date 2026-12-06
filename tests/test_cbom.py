"""Tests for the CBOM-style directory inventory."""

from __future__ import annotations

import datetime as dt
import json
import os

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from pqaudit import cbom
from pqaudit.cli import main


def _make_cert(key=None, key_size=2048, days=365, cn="inv.local"):
    if key is None:
        key = rsa.generate_private_key(
            public_exponent=65537, key_size=key_size
        )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _write_cert(path, cert):
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _write_key(path, key, password=None):
    enc = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            enc,
        )
    )


@pytest.fixture
def fixture_dir(tmp_path):
    key, cert = _make_cert()
    _write_cert(tmp_path / "server.pem", cert)
    _write_key(tmp_path / "server.key", key)
    (tmp_path / "nginx.conf").write_text(
        "server {\n"
        "  ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\n"
        "  ssl_ciphers HIGH:!aNULL:!MD5;\n"
        "  ssl_certificate /etc/ssl/server.pem;\n"
        "  ssl_certificate_key /etc/ssl/server.key;\n"
        "}\n"
    )
    (tmp_path / "libcrypto.so.1.1").write_bytes(
        b"\x00\x01 OpenSSL 1.1.1w 11 Sep 2023 \x00 ML-KEM-768\x00"
    )
    (tmp_path / "notes.txt").write_text("no crypto here")
    sub = tmp_path / "nested"
    sub.mkdir()
    _write_cert(sub / "ca.crt", cert)
    return tmp_path


class TestInventory:
    def test_finds_all_asset_kinds(self, fixture_dir):
        rep = cbom.inventory(fixture_dir)
        kinds = {a.kind for a in rep.assets}
        assert {"certificate", "private-key", "config", "binary"} <= kinds
        names = {p.name for p in fixture_dir.iterdir()}
        cert_paths = [a.path for a in rep.assets if a.kind == "certificate"]
        assert any(p.endswith("server.pem") for p in cert_paths)
        assert any(p.endswith("ca.crt") for p in cert_paths)

    def test_cert_properties(self, fixture_dir):
        rep = cbom.inventory(fixture_dir)
        cert = next(a for a in rep.assets
                    if a.kind == "certificate"
                    and a.path.endswith("server.pem"))
        assert cert.properties["algorithm"] == "RSA"
        assert cert.properties["key-size"] == "2048"
        assert cert.properties["pq-status"] == "classical (HNDL-exposed)"
        assert cert.properties["fingerprint-sha256"]

    def test_config_findings(self, fixture_dir):
        rep = cbom.inventory(fixture_dir)
        rules = {f["rule"] for f in rep.findings}
        assert "CBOM-DEPRECATED-PROTOCOL" in rules
        assert "CBOM-PQ-MATERIAL" in rules
        cfg = next(a for a in rep.assets if a.kind == "config")
        assert "TLSv1.3" in cfg.properties["protocols"]
        assert "TLSv1" in cfg.properties["deprecated-protocols"]
        assert "crypto-file-refs" in cfg.properties

    def test_binary_fingerprints(self, fixture_dir):
        rep = cbom.inventory(fixture_dir)
        binary = next(a for a in rep.assets if a.kind == "binary")
        assert "OpenSSL 1.1.1w" in binary.properties["crypto-libraries"]
        assert "ML-KEM" in binary.properties["pq-material"]
        rules = {f["rule"] for f in binary.findings}
        assert "CBOM-OLD-CRYPTO-LIB" in rules
        assert "CBOM-PQ-MATERIAL" in rules

    def test_summary_findings(self, fixture_dir):
        rep = cbom.inventory(fixture_dir)
        rules = {f["rule"] for f in rep.findings}
        assert "CBOM-PQ-MATERIAL-SUMMARY" in rules
        assert "CBOM-INVENTORY-SUMMARY" in rules
        assert "CBOM-NO-PQ-MATERIAL" not in rules

    def test_no_pq_material(self, tmp_path):
        key, cert = _make_cert()
        _write_cert(tmp_path / "c.pem", cert)
        rep = cbom.inventory(tmp_path)
        rules = {f["rule"] for f in rep.findings}
        assert "CBOM-NO-PQ-MATERIAL" in rules

    def test_encrypted_key(self, tmp_path):
        key, _cert = _make_cert()
        _write_key(tmp_path / "enc.key", key, password=b"hunter2")
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets if a.kind == "private-key")
        assert asset.properties["encrypted"] == "true"
        assert asset.properties["pq-status"] == "unknown"
        assert any(f["rule"] == "CBOM-ENCRYPTED-KEY"
                   for f in asset.findings)

    def test_ec_cert(self, tmp_path):
        eckey = ec.generate_private_key(ec.SECP256R1())
        _write_cert(tmp_path / "ec.pem", _make_cert(key=eckey)[1])
        rep = cbom.inventory(tmp_path)
        cert = next(a for a in rep.assets if a.kind == "certificate")
        assert cert.properties["algorithm"].startswith("EC-")

    def test_weak_rsa_cert_flagged(self, tmp_path):
        key, cert = _make_cert(key_size=1024)
        _write_cert(tmp_path / "weak.pem", cert)
        rep = cbom.inventory(tmp_path)
        cert_asset = next(a for a in rep.assets
                          if a.path.endswith("weak.pem"))
        assert any(f["rule"] == "CERT-WEAK-KEY"
                   for f in cert_asset.findings)

    def test_skip_dirs_and_junk(self, tmp_path):
        (tmp_path / ".git").mkdir()
        (tmp_path / ".git" / "config.pem").write_bytes(b"junk")
        (tmp_path / "random.bin").write_bytes(os.urandom(64))
        rep = cbom.inventory(tmp_path)
        assert all(".git" not in a.path for a in rep.assets)

    def test_extensionless_key_sniffed(self, tmp_path):
        key, _cert = _make_cert()
        _write_key(tmp_path / "id_ed25519", key)
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets if a.kind == "private-key")
        assert asset.path.endswith("id_ed25519")

    def test_empty_dir(self, tmp_path):
        rep = cbom.inventory(tmp_path)
        assert rep.assets == []
        assert any(f["rule"] == "CBOM-NO-PQ-MATERIAL"
                   for f in rep.findings)

    def test_missing_dir(self, tmp_path):
        rep = cbom.inventory(tmp_path / "nope")
        assert rep.errors

    def test_cbom_json_structure(self, fixture_dir):
        rep = cbom.inventory(fixture_dir)
        doc = rep.to_dict()
        assert doc["bomFormat"] == "CBOM"
        assert doc["specVersion"] == "1.0"
        assert doc["components"]
        comp = doc["components"][0]
        assert comp["type"] == "crypto-asset"
        assert {"name", "value"} <= set(comp["crypto_properties"][0])
        assert doc["findings"]

    def test_write_cbom(self, fixture_dir, tmp_path):
        rep = cbom.inventory(fixture_dir)
        out = tmp_path / "cbom.json"
        cbom.write_cbom(rep, out)
        doc = json.loads(out.read_text())
        assert doc["bomFormat"] == "CBOM"


class TestCompliancePolicy:
    def test_rsa2048_cert_flagged(self, tmp_path):
        key, cert = _make_cert(key_size=2048)
        _write_cert(tmp_path / "rsa2048.pem", cert)
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets
                     if a.path.endswith("rsa2048.pem"))
        assert asset.properties["compliance"] == "flagged"
        assert any(f["rule"] == "CBOM-NONCOMPLIANT-ALGO"
                   and f["severity"] == "high"
                   for f in rep.findings)

    def test_p384_cert_acceptable(self, tmp_path):
        eckey = ec.generate_private_key(ec.SECP384R1())
        _write_cert(tmp_path / "p384.pem", _make_cert(key=eckey)[1])
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets
                     if a.path.endswith("p384.pem"))
        assert asset.properties["compliance"] == "acceptable"

    def test_compliance_rollup_in_json(self, fixture_dir):
        rep = cbom.inventory(fixture_dir)
        doc = rep.to_dict()
        comp = doc["compliance"]
        assert comp["flagged"] >= 1
        assert "compliance-items" in doc
        item = doc["compliance-items"][0]
        assert {"path", "algorithm", "category", "reason"} <= set(item)

    def test_compliance_summary_finding(self, fixture_dir):
        rep = cbom.inventory(fixture_dir)
        assert any(f["rule"] == "CBOM-COMPLIANCE-SUMMARY"
                   for f in rep.findings)

    def test_key_compliance(self, tmp_path):
        key, _cert = _make_cert()
        _write_key(tmp_path / "k.pem", key)
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets if a.kind == "private-key")
        assert asset.properties["compliance"] == "flagged"


class TestSSHAssets:
    def test_ssh_config(self, tmp_path):
        sshdir = tmp_path / ".ssh"
        sshdir.mkdir()
        (sshdir / "config").write_text(
            "Host *\n"
            "  KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n"
            "  Ciphers aes128-ctr,aes256-ctr\n"
            "  HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n"
            "  IdentityFile ~/.ssh/id_ed25519\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets
                     if a.path.endswith(".ssh/config"))
        assert "ssh-kex" in asset.properties
        assert "ssh-ciphers" in asset.properties
        assert "ssh-hostkey" in asset.properties
        assert "crypto-file-refs" in asset.properties
        # curve25519 + group14 + ssh-ed25519 + rsa-sha2 all flagged
        assert asset.properties["compliance"] == "flagged"
        rules = {f["rule"] for f in rep.findings}
        assert "CBOM-NONCOMPLIANT-ALGO" in rules

    def test_ssh_config_pq_kex(self, tmp_path):
        sshdir = tmp_path / ".ssh"
        sshdir.mkdir()
        (sshdir / "config").write_text(
            "Host *\n"
            "  KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets
                     if a.path.endswith(".ssh/config"))
        assert asset.properties["compliance"] == "flagged"
        item = next(i for i in rep.compliance_items
                    if i["algorithm"] == "mlkem768x25519-sha256")
        assert item["category"] == "pqc"

    def test_authorized_keys(self, tmp_path):
        sshdir = tmp_path / ".ssh"
        sshdir.mkdir()
        (sshdir / "authorized_keys").write_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterialHere user@host\n"
            "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAA user2@host\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets
                     if a.path.endswith("authorized_keys"))
        assert asset.kind == "ssh-keys"
        assert "ssh-ed25519" in asset.properties["key-algorithms"]
        assert "ecdsa-sha2-nistp384" in asset.properties["key-algorithms"]
        # ed25519 flagged, nistp384 acceptable -> worst is flagged
        assert asset.properties["compliance"] == "flagged"

    def test_known_hosts(self, tmp_path):
        sshdir = tmp_path / ".ssh"
        sshdir.mkdir()
        (sshdir / "known_hosts").write_text(
            "example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake\n"
            "[10.0.0.1]:2222 ecdsa-sha2-nistp256 AAAAE2VjZHNh fake\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets
                     if a.path.endswith("known_hosts"))
        assert asset.kind == "ssh-keys"
        assert "ssh-ed25519" in asset.properties["key-algorithms"]

    def test_pub_key_file(self, tmp_path):
        (tmp_path / "id_rsa.pub").write_text(
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC fake user@host\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets
                     if a.path.endswith("id_rsa.pub"))
        assert asset.kind == "ssh-keys"
        assert "ssh-rsa" in asset.properties["key-algorithms"]

    def test_non_key_pub_skipped(self, tmp_path):
        (tmp_path / "random.pub").write_text("just some text\n")
        rep = cbom.inventory(tmp_path)
        assert all(not a.path.endswith(".pub") for a in rep.assets)


class TestManifestAssets:
    def test_requirements_txt(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            "flask==3.0\ncryptography==43.0\npyjwt==2.8\nrequests\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets
                     if a.path.endswith("requirements.txt"))
        assert asset.kind == "manifest"
        pkgs = asset.properties["crypto-packages"]
        assert "cryptography" in pkgs and "pyjwt" in pkgs
        assert "flask" not in pkgs and "requests" not in pkgs

    def test_package_json(self, tmp_path):
        (tmp_path / "package.json").write_text(
            '{"dependencies": {"express": "4.x", '
            '"jsonwebtoken": "9.0", "node-forge": "1.3"}}\n'
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets
                     if a.path.endswith("package.json"))
        assert asset.kind == "manifest"
        pkgs = asset.properties["crypto-packages"]
        assert "jsonwebtoken" in pkgs and "node-forge" in pkgs

    def test_go_mod(self, tmp_path):
        (tmp_path / "go.mod").write_text(
            "module example.com/x\n\nrequire (\n"
            "\tgolang.org/x/crypto v0.31.0\n"
            "\tgithub.com/cloudflare/circl v1.6.1\n"
            ")\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets if a.path.endswith("go.mod"))
        pkgs = asset.properties["crypto-packages"]
        assert "golang.org/x/crypto" in pkgs
        assert "pq-capable-packages" in asset.properties

    def test_manifest_without_crypto_skipped(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("flask\nrequests\n")
        rep = cbom.inventory(tmp_path)
        assert all(a.kind != "manifest" for a in rep.assets)

    def test_pycrypto_deprecated_dep(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("pycrypto==2.6\n")
        rep = cbom.inventory(tmp_path)
        assert any(f["rule"] == "CBOM-DEPRECATED-DEP"
                   for f in rep.findings)


class TestCLIInventory:
    def test_inventory_cmd(self, fixture_dir, capsys):
        rc = main(["inventory", str(fixture_dir)])
        out = capsys.readouterr().out
        assert "certificate" in out and "CBOM-" in out
        # fixture enables TLSv1 -> deprecated-protocol high finding
        assert rc == 1

    def test_inventory_high_exit(self, tmp_path):
        (tmp_path / "bad.conf").write_text("ssl_protocols SSLv3 TLSv1;\n")
        assert main(["inventory", str(tmp_path)]) == 1

    def test_inventory_json(self, fixture_dir, tmp_path, capsys):
        out = tmp_path / "inv.json"
        assert main(["inventory", str(fixture_dir), "--json", str(out)]) == 1
        doc = json.loads(out.read_text())
        assert doc["bomFormat"] == "CBOM"
        assert capsys.readouterr().out == ""
