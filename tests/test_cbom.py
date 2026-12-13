"""Tests for the CBOM-style directory inventory."""

from __future__ import annotations

import datetime as dt
import hashlib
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
        assert cert.properties["public-key-fingerprint-sha256"]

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

    def test_pem_bundle_inventories_every_certificate(self, tmp_path):
        _key1, cert1 = _make_cert(cn="one.local")
        _key2, cert2 = _make_cert(cn="two.local")
        (tmp_path / "bundle.pem").write_bytes(
            cert1.public_bytes(serialization.Encoding.PEM)
            + cert2.public_bytes(serialization.Encoding.PEM)
        )
        rep = cbom.inventory(tmp_path)
        certs = [
            a for a in rep.assets
            if a.kind == "certificate" and a.path.endswith("bundle.pem")
        ]
        assert len(certs) == 2
        assert {a.properties["subject"] for a in certs} == {
            "CN=one.local", "CN=two.local",
        }

    def test_combined_cert_key_pem_inventories_both(self, tmp_path):
        key, cert = _make_cert()
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        (tmp_path / "combined.pem").write_bytes(
            cert.public_bytes(serialization.Encoding.PEM) + key_pem
        )
        rep = cbom.inventory(tmp_path)
        kinds = {
            a.kind for a in rep.assets
            if a.path.endswith("combined.pem")
        }
        assert {"certificate", "private-key"} <= kinds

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
        assert doc["bomFormat"] == "CycloneDX"
        assert doc["specVersion"] == "1.6"
        assert doc["serialNumber"].startswith("urn:uuid:")
        assert doc["version"] == 1
        assert doc["components"]
        crypto = next(
            c for c in doc["components"]
            if c["type"] == "cryptographic-asset"
        )
        assert "cryptoProperties" in crypto
        assert crypto["cryptoProperties"]["assetType"] in {
            "algorithm", "certificate", "protocol",
            "related-crypto-material",
        }
        assert "findings" not in doc
        assert "compliance" not in doc
        finding_props = [
            p for p in doc["properties"]
            if p["name"].startswith("pqaudit:finding:")
        ]
        assert finding_props

    def test_write_cbom(self, fixture_dir, tmp_path):
        rep = cbom.inventory(fixture_dir)
        out = tmp_path / "cbom.json"
        cbom.write_cbom(rep, out)
        doc = json.loads(out.read_text())
        assert doc["bomFormat"] == "CycloneDX"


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
        comp = rep.compliance
        assert comp["flagged"] >= 1
        item = rep.compliance_items[0]
        assert {"path", "algorithm", "category", "reason", "cnsa_status"} <= set(item)
        compliance_props = [
            p for p in doc["properties"]
            if p["name"].startswith("pqaudit:compliance:")
        ]
        assert compliance_props
        item_props = [
            p for p in doc["properties"]
            if p["name"] == "pqaudit:compliance-item"
        ]
        assert item_props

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
        assert doc["bomFormat"] == "CycloneDX"
        assert capsys.readouterr().out == ""


class TestFourthPassRegressions:
    def test_encrypted_key_cbom_serializes(self, tmp_path):
        key, _cert = _make_cert()
        _write_key(tmp_path / "enc.key", key, password=b"hunter2")
        rep = cbom.inventory(tmp_path)
        doc = rep.to_dict()
        items = rep.compliance_items
        assert items and items[0]["cnsa_status"] == "unknown"
        assert items[0]["key_size"] == 0
        assert doc["components"]

    def test_rsa_sizes_get_distinct_components(self, tmp_path):
        for size in (2048, 3072):
            _write_cert(tmp_path / f"r{size}.pem", _make_cert(key_size=size)[1])
        rep = cbom.inventory(tmp_path)
        doc = rep.to_dict()
        comps = [
            c for c in doc["components"]
            if c.get("name") == "RSA"
            and c["cryptoProperties"]["assetType"] == "algorithm"
        ]
        assert len(comps) == 2
        assert len({c["bom-ref"] for c in comps}) == 2
        cats = {
            next(p["value"] for p in c["properties"]
                 if p["name"] == "pqaudit:advisory-category")
            for c in comps
        }
        assert cats == {"flagged", "acceptable"}

    def test_read_str_rejects_truncation(self):
        with pytest.raises(ValueError):
            cbom._read_str(b"\x00\x00\x00\x05ab", 0)

    def test_inventory_missing_dir_exit2(self, tmp_path):
        assert main(["inventory", str(tmp_path / "nope")]) == 2

    def test_inventory_json_unwritable_exit2(self, tmp_path):
        assert main([
            "inventory", str(tmp_path),
            "--json", str(tmp_path / "nope" / "out.json"),
        ]) == 2


class TestFifthPassRegressions:
    def test_duplicate_bom_refs_made_unique(self, tmp_path):
        key = rsa.generate_private_key(65537, 2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "b.local")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=365))
            .sign(key, hashes.SHA256())
        )
        pem = cert.public_bytes(serialization.Encoding.PEM)
        (tmp_path / "bundle.pem").write_bytes(pem + pem)
        doc = cbom.inventory(tmp_path).to_dict()
        refs = [c["bom-ref"] for c in doc["components"]]
        assert len(refs) == len(set(refs))

    def test_unparseable_pem_records_error(self, tmp_path):
        (tmp_path / "garbage.pem").write_bytes(
            b"-----BEGIN CERTIFICATE-----\n!!!notb64!!!\n"
            b"-----END CERTIFICATE-----\n")
        rep = cbom.inventory(tmp_path)
        assert any("garbage.pem" in e for e in rep.errors)

    def test_oversize_pem_skipped_without_read(self, tmp_path):
        p = tmp_path / "huge.pem"
        with open(p, "wb") as fh:
            fh.truncate(cbom.MAX_BINARY_BYTES + 1)
        rep = cbom.inventory(tmp_path)
        assert rep.files_scanned == 0
        assert any("huge.pem" in e for e in rep.errors)

    @pytest.mark.parametrize("algo", [
        "MLKEM768PrivateKey", "mlkem768x25519-sha256", "ML-DSA-65",
    ])
    def test_pq_status_compact_names(self, algo):
        assert cbom._pq_status(algo) == "post-quantum"


class TestSixthPassRegressions:
    @pytest.mark.skipif(
        not hasattr(os, "mkfifo"), reason="POSIX FIFOs only"
    )
    def test_fifo_is_skipped_not_read(self, tmp_path):
        os.mkfifo(tmp_path / "x.pem")
        rep = cbom.inventory(tmp_path)
        assert rep.files_scanned == 0

    def test_cipher_string_exclusions_are_not_enabled(self, tmp_path):
        (tmp_path / "nginx.conf").write_text(
            "ssl_protocols TLSv1.2 TLS1.0;\n"
            "ssl_ciphers HIGH:!aNULL:!MD5 @SECLEVEL=2;\n"
        )
        rep = cbom.inventory(tmp_path)
        rules = {f["rule"] for f in rep.findings}
        assert "CBOM-WEAK-CIPHER" not in rules
        algos = {i["algorithm"] for i in rep.compliance_items}
        assert "!aNULL" not in algos
        assert "!MD5" not in algos
        assert "@SECLEVEL=2" not in algos
        tls10 = next(
            i for i in rep.compliance_items if i["algorithm"] == "TLS1.0"
        )
        assert tls10["category"] == "deprecated"

    @pytest.mark.parametrize("bad_first", [False, True])
    def test_pem_bundle_salvages_valid_certificates(self, tmp_path,
                                                    bad_first):
        _key, cert = _make_cert()
        pem = cert.public_bytes(serialization.Encoding.PEM)
        bad = (
            b"-----BEGIN CERTIFICATE-----\n!!!notb64!!!\n"
            b"-----END CERTIFICATE-----\n"
        )
        data = bad + pem if bad_first else pem + bad
        (tmp_path / "bundle.pem").write_bytes(data)
        rep = cbom.inventory(tmp_path)
        certs = [a for a in rep.assets if a.kind == "certificate"]
        assert len(certs) == 1
        assert any(
            "bundle.pem" in e and "unparseable" in e for e in rep.errors
        )


class TestSeventhPassRegressions:
    def test_corrupt_der_records_parse_error(self, tmp_path):
        (tmp_path / "bad.der").write_bytes(b"not a certificate")
        rep = cbom.inventory(tmp_path)
        assert not rep.assets
        assert any("bad.der" in e and "no parseable" in e
                   for e in rep.errors)

    def test_unencrypted_pkcs12_inventories_key_and_certificates(self, tmp_path):
        from cryptography.hazmat.primitives.serialization import pkcs12

        key, cert = _make_cert()
        data = pkcs12.serialize_key_and_certificates(
            b"fixture", key, cert, None, serialization.NoEncryption()
        )
        (tmp_path / "bundle.pfx").write_bytes(data)
        rep = cbom.inventory(tmp_path)
        kinds = {a.kind for a in rep.assets}
        assert {"certificate", "private-key"} <= kinds
        key_asset = next(a for a in rep.assets if a.kind == "private-key")
        assert key_asset.properties["format"] == "pkcs12"
        assert key_asset.properties["algorithm"] == "RSA"

    def test_unreadable_pkcs12_is_inventoried_not_dropped(self, tmp_path):
        from cryptography.hazmat.primitives.serialization import pkcs12

        key, cert = _make_cert()
        data = pkcs12.serialize_key_and_certificates(
            b"fixture", key, cert, None,
            serialization.BestAvailableEncryption(b"pw"),
        )
        (tmp_path / "encrypted.p12").write_bytes(data)
        rep = cbom.inventory(tmp_path)
        asset = next((a for a in rep.assets if a.path.endswith("encrypted.p12")), None)
        assert asset is not None
        assert asset.kind == "private-key"
        assert asset.properties["format"] == "pkcs12"
        assert any(f["rule"] == "CBOM-PKCS12-UNREADABLE"
                   for f in asset.findings)

    def test_ssh_config_equals_separator(self, tmp_path):
        (tmp_path / "ssh_config").write_text(
            "Host *\n  KexAlgorithms=curve25519-sha256\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets if a.path.endswith("ssh_config"))
        assert asset.properties["ssh-kex"] == "curve25519-sha256"

    def test_openssh_certificate_key_type_is_not_truncated(self, tmp_path):
        (tmp_path / "authorized_keys").write_text(
            "ssh-ed25519-cert-v01@openssh.com AAAA fake user@host\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets if a.path.endswith("authorized_keys"))
        assert "ssh-ed25519-cert-v01@openssh.com" in (
            asset.properties["key-algorithms"]
        )

    def test_quoted_config_values_are_clean_tokens(self, tmp_path):
        (tmp_path / "nginx.conf").write_text(
            'ssl_protocols "TLSv1.2 TLSv1.3";\n'
            "ssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384:!aNULL';\n"
        )
        rep = cbom.inventory(tmp_path)
        algos = {i["algorithm"] for i in rep.compliance_items}
        assert "TLSv1.3" in algos
        assert "ECDHE-RSA-AES256-GCM-SHA384" in algos
        assert not any(a.startswith(("'", '"')) for a in algos)
        assert "!aNULL" not in algos

    @pytest.mark.parametrize("filename,text", [
        ("x.yaml", "ssl_protocols: TLSv1.0\n"),
        ("x.json", '{"ssl_protocols": "TLSv1.0"}\n'),
    ])
    def test_colon_separated_config_directives(self, tmp_path, filename, text):
        (tmp_path / filename).write_text(text)
        rep = cbom.inventory(tmp_path)
        item = next(
            (i for i in rep.compliance_items if i["algorithm"] == "TLSv1.0"),
            None,
        )
        assert item is not None
        assert item["category"] == "deprecated"

    def test_config_without_crypto_directives_is_not_an_asset(self, tmp_path):
        (tmp_path / "data.json").write_text('{"foo": 1}\n')
        rep = cbom.inventory(tmp_path)
        assert not rep.assets


def test_colon_separated_named_groups_split(tmp_path):
    (tmp_path / "nginx.conf").write_text(
        "ssl_ecdh_curve X25519:P-384;\n"
    )
    rep = cbom.inventory(tmp_path)
    algos = {i["algorithm"] for i in rep.compliance_items}
    assert "X25519" in algos
    assert "P-384" in algos
    assert "X25519:P-384" not in algos


def test_seclevel_suffix_is_not_inventoried_as_cipher(tmp_path):
    (tmp_path / "openssl.cnf").write_text(
        "CipherString = DEFAULT@SECLEVEL=2\n"
    )
    rep = cbom.inventory(tmp_path)
    algos = {i["algorithm"] for i in rep.compliance_items}
    assert "DEFAULT@SECLEVEL=2" not in algos
    assert "@SECLEVEL=2" not in algos
    assert not any("SECLEVEL" in a for a in algos)


def test_apache_directives_are_inventoried(tmp_path):
    (tmp_path / "site.conf").write_text(
        "SSLProtocol all -TLSv1.0 -TLSv1.1\n"
        "SSLCipherSuite HIGH:!aNULL:!MD5\n"
        "SSLCertificateFile /etc/ssl/certs/site.crt\n"
        "SSLCertificateKeyFile /etc/ssl/private/site.key\n"
    )
    rep = cbom.inventory(tmp_path)
    assets = [a for a in rep.assets if a.kind == "config"]
    assert len(assets) == 1
    props = assets[0].properties
    assert "all" in props["protocols"]
    assert "-TLSv1.0" in props["protocols"]
    assert "HIGH" in props["cipher-suites"]
    assert "/etc/ssl/certs/site.crt" in props["crypto-file-refs"]
    algos = {i["algorithm"] for i in rep.compliance_items}
    # Set selectors are listed but never judged as algorithms.
    assert "all" not in algos
    assert "HIGH" not in algos


def test_haproxy_bind_options_do_not_pollute_protocols(tmp_path):
    (tmp_path / "haproxy.cfg").write_text(
        "bind :443 ssl crt /etc/ssl/haproxy.pem "
        "ssl-min-proto TLSv1.0 ssl-max-proto TLSv1.3 "
        "ciphersuites TLS_AES_256_GCM_SHA384\n"
    )
    rep = cbom.inventory(tmp_path)
    assets = [a for a in rep.assets if a.kind == "config"]
    assert len(assets) == 1
    protos = assets[0].properties["protocols"].split(",")
    assert protos == ["TLSv1.0", "TLSv1.3"]
    algos = {i["algorithm"] for i in rep.compliance_items}
    assert "ciphersuites" not in algos
    assert "ssl-max-proto" not in algos


def test_symlinked_directory_is_recorded_not_followed(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "nginx.conf").write_text("ssl_protocols TLSv1.2;\n")
    root = tmp_path / "root"
    root.mkdir()
    (root / "linkdir").symlink_to(real, target_is_directory=True)
    rep = cbom.inventory(root)
    assert rep.assets == []
    assert any(
        "symlinked directory not followed" in e for e in rep.errors)


class TestEvidenceHardeningRegressions:
    def test_commented_protocol_directive_is_ignored(self, tmp_path):
        (tmp_path / "nginx.conf").write_text(
            "# ssl_protocols TLSv1.0;\n"
            "ssl_protocols TLSv1.2;\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets if a.kind == "config")
        assert "deprecated-protocols" not in asset.properties
        assert not any(
            f["rule"] == "CBOM-DEPRECATED-PROTOCOL"
            for f in asset.findings
        )
        algos = {i["algorithm"] for i in rep.compliance_items}
        assert "TLSv1.0" not in algos

    def test_apache_negative_protocols_are_not_enabled(self, tmp_path):
        (tmp_path / "site.conf").write_text(
            "SSLProtocol all -TLSv1.0 -TLSv1.1\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets if a.kind == "config")
        assert not any(
            f["rule"] == "CBOM-DEPRECATED-PROTOCOL"
            for f in asset.findings
        )
        algos = {i["algorithm"] for i in rep.compliance_items}
        assert "TLSv1.0" not in algos
        assert "-TLSv1.0" not in algos
        assert "TLSv1.0" in asset.properties["disabled-protocols"]

    def test_apache_positive_deprecated_protocol_still_flagged(self, tmp_path):
        (tmp_path / "site.conf").write_text(
            "SSLProtocol all +TLSv1.0 -TLSv1.1\n"
        )
        rep = cbom.inventory(tmp_path)
        asset = next(a for a in rep.assets if a.kind == "config")
        assert asset.properties["deprecated-protocols"] == "TLSv1.0"
        assert any(
            f["rule"] == "CBOM-DEPRECATED-PROTOCOL"
            for f in asset.findings
        )
        algos = {i["algorithm"] for i in rep.compliance_items}
        assert "TLSv1.0" in algos
        assert "-TLSv1.1" not in algos

    def test_openssh_key_blob_requires_magic(self, tmp_path):
        import base64

        def ssh_string(value):
            return len(value).to_bytes(4, "big") + value

        public = ssh_string(b"ssh-ed25519") + ssh_string(b"0" * 32)
        blob = (
            b"X" * len(b"openssh-key-v1\x00")
            + ssh_string(b"none")
            + ssh_string(b"none")
            + ssh_string(b"")
            + (1).to_bytes(4, "big")
            + ssh_string(public)
        )
        armored = (
            b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + base64.b64encode(blob)
            + b"\n-----END OPENSSH PRIVATE KEY-----\n"
        )
        assert cbom._key_asset(tmp_path / "id_bad", armored, []) is None
