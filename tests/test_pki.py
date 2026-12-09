"""Tests for chain validation and extended certificate checks."""

from __future__ import annotations

import datetime as dt
import hashlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pqaudit import cert as certmod
from pqaudit import pki
from pqaudit.cli import main


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _key_usage(ca: bool):
    return x509.KeyUsage(
        digital_signature=not ca,
        content_commitment=False,
        key_encipherment=not ca,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=None,
        decipher_only=None,
    )


def _make_ca(cn, key, issuer_name, issuer_key, days=3650):
    now = dt.datetime.now(dt.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .add_extension(_key_usage(True), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
        .sign(issuer_key, hashes.SHA256())
    )


def _make_leaf(cn, san_dns, key, issuer_name, issuer_key, eku=None):
    now = dt.datetime.now(dt.timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(_key_usage(False), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(d) for d in san_dns]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    if eku is not None:
        b = b.add_extension(
            x509.ExtendedKeyUsage(eku), critical=False
        )
    return b.sign(issuer_key, hashes.SHA256())


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


class TestChainVerify:
    def _fixture(self):
        rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ik = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        lk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        root = _make_ca("root", rk, _name("root"), rk)
        inter = _make_ca("inter", ik, root.subject, rk)
        leaf = _make_leaf(
            "leaf", ["leaf.example.com"], lk, inter.subject, ik,
            eku=[ExtendedKeyUsageOID.SERVER_AUTH],
        )
        return rk, root, inter, lk, leaf

    def test_valid_chain(self):
        _, root, inter, _, leaf = self._fixture()
        res = pki.verify_chain(leaf, [inter], [root])
        assert res.ok and res.depth == 3
        assert res.chain[0].startswith("CN=leaf")
        assert res.chain[-1].startswith("CN=root")
        assert res.leaf_fingerprint_sha256 == hashlib.sha256(
            leaf.public_bytes(serialization.Encoding.DER)
        ).hexdigest()
        assert len(res.chain_fingerprints_sha256) == len(res.chain)
        assert len(res.chain_public_key_sha256) == len(res.chain)
        assert all(res.chain_public_key_sha256)

    def test_untrusted_root(self):
        _, _, inter, _, leaf = self._fixture()
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        bad_root = _make_ca("other", other, _name("other"), other)
        res = pki.verify_chain(leaf, [inter], [bad_root])
        assert not res.ok and res.error

    def test_name_mismatch(self):
        _, root, inter, _, leaf = self._fixture()
        res = pki.verify_chain(
            leaf, [inter], [root], name="wrong.example.com"
        )
        assert not res.ok
        assert "subjectAltName" in res.error

    def test_client_eku_required(self):
        _, root, inter, _, leaf = self._fixture()
        res = pki.verify_chain(
            leaf, [inter], [root], for_client=True
        )
        assert not res.ok

    def test_bundle_roundtrip(self, tmp_path):
        _, root, inter, _, leaf = self._fixture()
        bundle = tmp_path / "chain.pem"
        bundle.write_bytes(_pem(leaf) + _pem(inter))
        rootf = tmp_path / "root.pem"
        rootf.write_bytes(_pem(root))
        certs = pki.load_cert_file(str(bundle))
        assert len(certs) == 2
        roots = pki.collect_roots([str(rootf)], [], False)
        res = pki.verify_chain(certs[0], certs[1:], roots)
        assert res.ok

    def test_load_der(self, tmp_path):
        _, root, _, _, _ = self._fixture()
        f = tmp_path / "r.der"
        f.write_bytes(root.public_bytes(serialization.Encoding.DER))
        certs = pki.load_cert_file(str(f))
        assert len(certs) == 1

    def test_missing_file(self):
        with pytest.raises(pki.ChainError):
            pki.load_cert_file("/nonexistent/x.pem")


class TestCertExtensions:
    def test_key_usage_and_eku(self):
        key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        now = dt.datetime.now(dt.timezone.utc)
        name = _name("ext.test")
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(_key_usage(False), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH]
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("a.b")]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        info = certmod.inspect_cert(cert)
        assert "digital_signature" in info.key_usage
        assert "key_cert_sign" not in info.key_usage
        assert info.extended_key_usage == ["serverAuth"]

    def test_ca_without_cert_sign_flagged(self):
        key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        now = dt.datetime.now(dt.timezone.utc)
        name = _name("badca")
        ku = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=None,
            decipher_only=None,
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(ku, critical=True)
            .sign(key, hashes.SHA256())
        )
        info = certmod.inspect_cert(cert)
        assert any(
            f.rule == "CERT-CA-NO-CERT-SIGN" for f in info.findings
        )

    def test_leaf_without_san_flagged(self):
        key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        now = dt.datetime.now(dt.timezone.utc)
        name = _name("nosan")
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        info = certmod.inspect_cert(cert)
        assert any(f.rule == "CERT-NO-SAN" for f in info.findings)

    def test_pqc_mldsa_cert_detected(self):
        key = mldsa.MLDSA65PrivateKey.generate()
        now = dt.datetime.now(dt.timezone.utc)
        name = _name("pqc.example")
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .sign(key, None)
        )
        info = certmod.inspect_cert(cert)
        assert info.pqc_signature == "ML-DSA-65"
        assert info.pqc_key == "ML-DSA-65"
        rules = {f.rule for f in info.findings}
        assert "CERT-PQC-SIG" in rules and "CERT-PQC-KEY" in rules

    def test_classical_cert_no_pqc(self):
        key = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.timezone.utc)
        name = _name("ec.example")
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hashes.SHA256())
        )
        info = certmod.inspect_cert(cert)
        assert info.pqc_signature == ""
        assert info.pqc_key == ""


class TestChainCLI:
    def test_chain_cmd_ok(self, tmp_path, capsys):
        rk = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        lk = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        root = _make_ca("cliroot", rk, _name("cliroot"), rk)
        leaf = _make_leaf(
            "cli", ["cli.example.com"], lk, root.subject, rk,
            eku=[ExtendedKeyUsageOID.SERVER_AUTH],
        )
        bundle = tmp_path / "b.pem"
        bundle.write_bytes(_pem(leaf))
        rootf = tmp_path / "r.pem"
        rootf.write_bytes(_pem(root))
        rc = main(
            [
                "chain", str(bundle),
                "--root", str(rootf),
                "--no-system-roots",
            ]
        )
        assert rc == 0
        assert '"ok": true' in capsys.readouterr().out

    def test_chain_cmd_fail(self, tmp_path):
        lk = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        rk = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        root = _make_ca("otherroot", rk, _name("otherroot"), rk)
        leaf = _make_leaf(
            "cli2", ["cli2.example.com"], lk, root.subject, rk,
            eku=[ExtendedKeyUsageOID.SERVER_AUTH],
        )
        bundle = tmp_path / "b.pem"
        bundle.write_bytes(_pem(leaf))
        rc = main(
            [
                "chain", str(bundle),
                "--no-system-roots",
                "--name", "x.example.com",
            ]
        )
        # no trust anchors at all -> exit 2
        assert rc == 2


class TestFourthPassRegressions:
    def test_truncated_pem_block_raises(self):
        _, root, _, _, leaf = TestChainVerify()._fixture()
        data = _pem(leaf) + b"-----BEGIN CERTIFICATE-----\ntruncated\n"
        with pytest.raises(pki.ChainError):
            pki.load_pem_certs(data)

    def test_ip_san_chain_by_explicit_ip_and_fallback(self):
        import ipaddress

        rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        lk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = dt.datetime.now(dt.timezone.utc)
        root = _make_ca("root", rk, _name("root"), rk)
        b = (
            x509.CertificateBuilder()
            .subject_name(_name("leaf"))
            .issuer_name(root.subject)
            .public_key(lk.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(_key_usage(False), critical=True)
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.IPAddress(ipaddress.ip_address("10.0.0.5"))]
                ),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(rk.public_key()),
                critical=False,
            )
        )
        leaf_ip = b.sign(rk, hashes.SHA256())
        res = pki.verify_chain(leaf_ip, [], [root], name="10.0.0.5")
        assert res.ok, res.error
        res2 = pki.verify_chain(leaf_ip, [], [root])
        assert res2.ok, res2.error

    def test_bracketed_ip_name(self):
        # --name "[2001:db8::1]" must parse as an IP literal, not DNS.
        from cryptography.x509 import verification

        _, _, _, _, leaf = TestChainVerify()._fixture()
        subj = pki._subject_for(leaf, "[2001:db8::1]")
        assert isinstance(subj, verification.IPAddress)


class TestSeventhPassRegressions:
    def test_salvage_loads_valid_blocks_around_corrupt_one(self, tmp_path):
        # A root file with one corrupt PEM block must keep its valid
        # certificates in salvage mode (used for trust directories),
        # while the default strict load still rejects the bundle.
        rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        root = _make_ca("root", rk, _name("root"), rk)
        data = (
            _pem(root)
            + b"-----BEGIN CERTIFICATE-----\nAAAA\n"
              b"-----END CERTIFICATE-----\n"
            + _pem(root)
        )
        with pytest.raises(ValueError):
            pki.load_pem_certs(data)
        certs = pki.load_pem_certs(data, salvage=True)
        assert [c.subject for c in certs] == [root.subject, root.subject]
        (tmp_path / "roots.pem").write_bytes(data)
        assert len(pki.load_root_dir(tmp_path)) == 2

    def test_malformed_san_falls_back_to_cn(self):
        # A SAN extension with invalid DER must not leak a raw
        # ValueError out of subject derivation; the CN is the fallback.
        rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subj = _name("cn.example")
        leaf = (
            x509.CertificateBuilder()
            .subject_name(subj).issuer_name(subj)
            .public_key(rk.public_key()).serial_number(9)
            .not_valid_before(dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc))
            .not_valid_after(dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc))
            .add_extension(
                x509.UnrecognizedExtension(
                    x509.OID_SUBJECT_ALTERNATIVE_NAME, b"\x30\x03\x02\x01\xff"),
                critical=False,
            )
            .sign(rk, hashes.SHA256())
        )
        subject = pki._subject_for(leaf, None)
        from cryptography.x509 import verification
        assert isinstance(subject, verification.DNSName)

    def test_unreadable_ca_file_is_skipped(self, tmp_path):
        rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        root = _make_ca("root", rk, _name("root"), rk)
        (tmp_path / "root.pem").write_bytes(_pem(root))
        unreadable = tmp_path / "unreadable.pem"
        unreadable.write_text("not a cert")
        unreadable.chmod(0)
        try:
            roots = pki.load_root_dir(tmp_path)
        finally:
            unreadable.chmod(0o600)
        assert len(roots) == 1
        assert roots[0].subject == root.subject


class TestEvidenceHardeningRegressions:
    def test_client_leaf_without_name_material_needs_no_subject(self):
        rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        lk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        root = _make_ca("root", rk, _name("root"), rk)
        now = dt.datetime.now(dt.timezone.utc)
        leaf_name = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "client"),
        ])
        leaf = (
            x509.CertificateBuilder()
            .subject_name(leaf_name)
            .issuer_name(root.subject)
            .public_key(lk.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(_key_usage(False), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName([
                    x509.UniformResourceIdentifier("urn:example:client")
                ]),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    rk.public_key()
                ),
                critical=False,
            )
            .sign(rk, hashes.SHA256())
        )
        res = pki.verify_chain(leaf, [], [root], for_client=True)
        assert res.ok, res.error

    def test_ipv4_mapped_ipv6_name_matches_ipv4_san(self):
        import ipaddress

        rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        lk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        root = _make_ca("root", rk, _name("root"), rk)
        now = dt.datetime.now(dt.timezone.utc)
        leaf = (
            x509.CertificateBuilder()
            .subject_name(_name("leaf"))
            .issuer_name(root.subject)
            .public_key(lk.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(_key_usage(False), critical=True)
            .add_extension(
                x509.SubjectAlternativeName([
                    x509.IPAddress(ipaddress.ip_address("10.0.0.5"))
                ]),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    rk.public_key()
                ),
                critical=False,
            )
            .sign(rk, hashes.SHA256())
        )
        res = pki.verify_chain(
            leaf, [], [root], name="::ffff:10.0.0.5"
        )
        assert res.ok, res.error
