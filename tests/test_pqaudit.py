"""Tests for pqaudit cert checks, TLS probing, and scan."""

from __future__ import annotations

import datetime as dt
import socket
import subprocess
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from pqaudit import cert as certmod
from pqaudit import scan as scanmod
from pqaudit import tls as tlsmod
from pqaudit.cli import main


def _make_cert(
    key=None,
    key_size=2048,
    days=365,
    sig_hash=hashes.SHA256(),
    cn="test.local",
    ca=False,
    not_before_days_ago=1,
):
    if key is None:
        key = rsa.generate_private_key(
            public_exponent=65537, key_size=key_size
        )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=not_before_days_ago))
        .not_valid_after(now + dt.timedelta(days=days))
    )
    bc = x509.BasicConstraints(ca=ca, path_length=None)
    builder = builder.add_extension(bc, critical=True)
    cert = builder.sign(key, sig_hash)
    return key, cert


def _write_pair(tmp_path, key, cert, prefix="srv"):
    kp = tmp_path / f"{prefix}.key"
    cp = tmp_path / f"{prefix}.pem"
    kp.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(kp), str(cp)


class TestCert:
    def test_valid_cert(self, tmp_path):
        key, cert = _make_cert(ca=True)
        cp = tmp_path / "c.pem"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        info = certmod.load_cert(str(cp))
        assert info.key_algorithm == "RSA" and info.key_size == 2048
        assert info.self_signed and info.is_ca
        assert not any(f.severity == "high" for f in info.findings)

    def test_weak_rsa(self, tmp_path):
        key, cert = _make_cert(key_size=1024, ca=True)
        cp = tmp_path / "c.pem"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        info = certmod.load_cert(str(cp))
        rules = {f.rule for f in info.findings}
        assert "CERT-WEAK-KEY" in rules

    def test_expired(self, tmp_path):
        key, cert = _make_cert(days=-10, ca=True, not_before_days_ago=30)
        cp = tmp_path / "c.pem"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        info = certmod.load_cert(str(cp))
        assert any(f.rule == "CERT-EXPIRED" for f in info.findings)

    def test_sha1_sig(self):
        # cryptography refuses SHA-1 signing; exercise the check
        # directly on a synthetic CertInfo instead.
        import datetime as _dt

        info = certmod.CertInfo(
            subject="s", issuer="i", sig_algorithm="sha1WithRSAEncryption"
        )
        certmod._run_checks(
            None, info, _dt.datetime.now(_dt.timezone.utc)
        )
        assert any(f.rule == "CERT-SHA1" for f in info.findings)

    def test_self_signed_leaf_flagged(self, tmp_path):
        key, cert = _make_cert(ca=False)
        cp = tmp_path / "c.pem"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        info = certmod.load_cert(str(cp))
        assert any(f.rule == "CERT-SELF-SIGNED" for f in info.findings)

    def test_no_basic_constraints(self):
        # Extensionless cert must not crash the inspector.
        key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "v1")])
        now = dt.datetime.now(dt.timezone.utc)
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
        assert info.is_ca is False
        assert info.key_algorithm == "RSA"

    def test_not_yet_valid(self):
        key, cert = _make_cert(not_before_days_ago=-5, ca=True)
        info = certmod.inspect_cert(cert)
        assert any(f.rule == "CERT-NOT-YET-VALID" for f in info.findings)


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    """Local openssl s_server for probe tests."""
    tmp = tmp_path_factory.mktemp("tls")
    key, cert = _make_cert(cn="localhost", ca=False)
    kp, cp = _write_pair(tmp, key, cert)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    proc = subprocess.Popen(
        [
            "openssl", "s_server", "-accept", str(port),
            "-cert", cp, "-key", kp,
            "-www", "-naccept", "200",
            "-tls1_2",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield port
    proc.terminate()
    proc.wait(timeout=5)


@pytest.fixture
def fast_probe(monkeypatch):
    monkeypatch.setattr(tlsmod, "PROTOCOLS", tlsmod.PROTOCOLS[:2])
    monkeypatch.setattr(tlsmod, "GROUPS", tlsmod.GROUPS[:3])
    monkeypatch.setattr(tlsmod, "PROBE_TIMEOUT", 5)


class TestTlsProbe:
    def test_probe_local_server(self, tls_server, fast_probe):
        rep = tlsmod.probe("127.0.0.1", tls_server)
        assert rep.protocols["TLS1.3"].ok or rep.protocols["TLS1.2"].ok
        assert set(rep.groups) == set(tlsmod.GROUPS)
        assert rep.cert_pem.startswith("-----BEGIN CERTIFICATE-----")

    def test_cert_fetch(self, tls_server, fast_probe):
        pem, err = tlsmod.fetch_cert("127.0.0.1", tls_server)
        assert pem and "BEGIN CERTIFICATE" in pem


class TestScan:
    def test_scan_local(self, tls_server, fast_probe):
        rep = scanmod.scan_target("127.0.0.1", tls_server)
        rules = {f["rule"] for f in rep.findings}
        assert "TLS-PQC-READY" in rules or "TLS-NO-PQC" in rules
        assert rep.cert is not None
        # self-signed test cert should surface
        assert any("SELF-SIGNED" in r for r in rules)

    def test_analyze_deprecated(self):
        class R:
            def __init__(self, ok):
                self.ok = ok
                self.protocol = "TLS1.0"
                self.cipher = "x"
                self.group = ""
                self.verify = ""
                self.error = ""

        protos = {
            "TLS1.3": R(False), "TLS1.2": R(True),
            "TLS1.1": R(True), "TLS1.0": R(False),
        }
        findings = scanmod.analyze_protocols(protos, {"X25519MLKEM768": True})
        rules = {f["rule"] for f in findings}
        assert "TLS-DEPRECATED-PROTOCOL" in rules
        assert "TLS-PQC-READY" in rules


class TestHostPort:
    @pytest.mark.parametrize(
        "target,host,port",
        [
            ("example.com", "example.com", None),
            ("example.com:8443", "example.com", 8443),
            ("127.0.0.1:443", "127.0.0.1", 443),
            ("::1", "::1", None),
            ("[::1]", "::1", None),
            ("[::1]:8443", "::1", 8443),
        ],
    )
    def test_split(self, target, host, port):
        from pqaudit.cli import _split_hostport

        assert _split_hostport(target) == (host, port)

    @pytest.mark.parametrize("target", ["host:abc", "[::1", "[::1]x:1"])
    def test_bad_target(self, target):
        from pqaudit.cli import _split_hostport

        with pytest.raises(ValueError):
            _split_hostport(target)

    def test_scan_bad_port_exit2(self, capsys):
        assert main(["scan", "host:abc", "--no-probe"]) == 2


class TestScanPem:
    def test_bad_pem(self):
        cert_dict, findings = scanmod.scan_cert_pem("junk", "t")
        assert cert_dict == {}
        assert findings[0]["rule"] == "CERT-PARSE"

    def test_unreachable(self):
        class R:
            def __init__(self, ok=False):
                self.ok = ok
                self.protocol = ""
                self.cipher = ""
                self.group = ""
                self.verify = ""
                self.error = "refused"

        protos = {k: R() for k in ("TLS1.3", "TLS1.2", "TLS1.1", "TLS1.0")}
        findings = scanmod.analyze_protocols(protos, {})
        rules = {f["rule"] for f in findings}
        assert "TLS-UNREACHABLE" in rules
        assert "TLS-NO-PQC" not in rules


class TestCLI:
    def test_cert_cmd(self, tmp_path, capsys):
        key, cert = _make_cert(key_size=1024, ca=True)
        cp = tmp_path / "weak.pem"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        rc = main(["cert", str(cp)])
        assert rc == 1
        assert "CERT-WEAK-KEY" in capsys.readouterr().out

    def test_cert_cmd_clean(self, tmp_path):
        key, cert = _make_cert(ca=True)
        cp = tmp_path / "ok.pem"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        assert main(["cert", str(cp)]) == 0
