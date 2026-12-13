"""Tests for pqaudit cert checks, TLS probing, and scan."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import socket
import subprocess
import time
import tomllib
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

import pqaudit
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


def _make_san_cert(cn: str, san_dns: list[str]):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(d) for d in san_dns]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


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

    def test_self_signed_requires_signature_verification(self):
        subject_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        signing_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "same")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(subject_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .sign(signing_key, hashes.SHA256())
        )
        info = certmod.inspect_cert(cert)
        assert not info.self_signed

    def test_true_self_signed_signature_verifies(self):
        _key, cert = _make_cert(ca=True)
        info = certmod.inspect_cert(cert)
        assert info.self_signed


class TestParseBrief:
    def test_openssl3_tls13_brief_output(self):
        out = (
            "CONNECTION ESTABLISHED\n"
            "Protocol version: TLSv1.3\n"
            "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
            "Peer certificate: CN=cloudflare.com\n"
            "Hash used: SHA256\n"
            "Signature type: ecdsa_secp256r1_sha256\n"
            "Verification: OK\n"
            "Negotiated TLS1.3 group: X25519MLKEM768\n"
            "DONE\n"
        )
        res = tlsmod._parse_brief(out, "")
        assert res.ok
        assert res.protocol == "TLSv1.3"
        assert res.cipher == "TLS_AES_256_GCM_SHA384"
        assert res.group == "X25519MLKEM768"
        assert res.verify == "OK"

    def test_openssl3_tls12_brief_output(self):
        out = (
            "CONNECTION ESTABLISHED\n"
            "Protocol version: TLSv1.2\n"
            "Ciphersuite: ECDHE-RSA-AES256-GCM-SHA384\n"
            "Peer certificate: CN=localhost\n"
            "Hash used: SHA256\n"
            "Signature type: rsa_pss_rsae_sha256\n"
            "Verification error: self-signed certificate\n"
            "Peer Temp Key: X25519, 253 bits\n"
            "DONE\n"
        )
        res = tlsmod._parse_brief(out, "")
        assert res.ok
        assert res.protocol == "TLSv1.2"
        assert res.cipher == "ECDHE-RSA-AES256-GCM-SHA384"
        assert res.group == "X25519"
        assert res.verify == "self-signed certificate"

    def test_openssl3_ecdh_temp_key_output(self):
        out = (
            "CONNECTION ESTABLISHED\n"
            "Protocol version: TLSv1.3\n"
            "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
            "Verification: OK\n"
            "Peer Temp Key: ECDH, prime256v1, 256 bits\n"
            "DONE\n"
        )
        res = tlsmod._parse_brief(out, "")
        assert res.group == "prime256v1"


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


class TestEvidenceModel:
    def test_package_version_matches_project_metadata(self):
        data = tomllib.loads(
            (Path(__file__).parents[1] / "pyproject.toml").read_text()
        )
        assert pqaudit.__version__ == data["project"]["version"]

    def test_cert_fingerprints_are_reported(self):
        _key, cert = _make_cert(ca=True)
        info = certmod.inspect_cert(cert)
        expected_cert = hashlib.sha256(
            cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest()
        expected_key = hashlib.sha256(
            cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).hexdigest()
        assert info.fingerprint_sha256 == expected_cert
        assert info.public_key_sha256 == expected_key

    def test_scan_cert_includes_fingerprints(self):
        _key, cert = _make_san_cert(
            "www.good.example", ["www.good.example"]
        )
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        cert_dict, _findings = scanmod.scan_cert_pem(
            pem, "www.good.example:443"
        )
        assert cert_dict["fingerprint_sha256"] == hashlib.sha256(
            cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest()
        assert cert_dict["public_key_sha256"]

    def test_cert_json_includes_fingerprints(self, tmp_path):
        _key, cert = _make_cert(ca=True)
        cp = tmp_path / "ok.pem"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        out = tmp_path / "cert.json"
        assert main(["cert", str(cp), "--json", str(out)]) == 0
        payload = json.loads(out.read_text())
        assert payload["fingerprint_sha256"] == hashlib.sha256(
            cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest()
        assert payload["public_key_sha256"]

    def test_scan_report_evidence_envelope_no_probe(self):
        rep = scanmod.scan_target(
            "example.com", 8443, do_probe=False, input_target="example.com"
        )
        data = rep.to_dict()
        assert data["target"] == "example.com:8443"
        assert data["schema_version"] == 1
        assert data["observed_at"].endswith("Z")
        assert data["target_evidence"] == {
            "input": "example.com",
            "host": "example.com",
            "port": 8443,
            "resolved_addresses": [],
            "connected_address": "",
        }
        scanner = data["scanner"]
        assert scanner["pqaudit_version"] == pqaudit.__version__
        assert scanner["python_version"]
        assert "openssl_version" in scanner
        assert "openssl_supported_groups" in scanner
        evidence = data["evidence"]
        assert "protocols" in evidence["observed"]
        assert "findings" in evidence["inferred"]
        assert "implementation-correctness" in evidence["not_assessed"]
        assert "production-traffic-share" in evidence["not_assessed"]

    def test_scanner_metadata_uses_openssl_capabilities(self, monkeypatch):
        monkeypatch.setattr(
            tlsmod, "openssl_version", lambda: "OpenSSL test 1.0"
        )
        monkeypatch.setattr(
            tlsmod, "local_tls_groups", lambda: ("X25519MLKEM768", "X25519")
        )
        meta = scanmod.scanner_metadata()
        assert meta["openssl_version"] == "OpenSSL test 1.0"
        assert meta["openssl_supported_groups"] == [
            "X25519MLKEM768", "X25519"
        ]

    @pytest.mark.parametrize("err,expected", [
        ("timeout", "timeout"),
        ("connect:errno=111, Connection refused", "tcp-connect"),
        ("getaddrinfo: Name or service not known", "dns-resolution"),
        ("error: sslv3 alert no shared cipher", "handshake-rejected"),
        ("error: sslv3 alert peer did not return a certificate", "certificate-unavailable"),
        ("unexpected output", "inconclusive"),
    ])
    def test_probe_failure_classes(self, err, expected):
        res = tlsmod._parse_brief("", err)
        assert not res.ok
        assert res.error_class == expected

    def test_protocol_error_class_is_serialized(self):
        result = tlsmod.ProbeResult(
            ok=False, error="refused", error_class="tcp-connect"
        )
        rep = scanmod.ScanReport(target="example.com:443")
        rep.protocols = {"TLS1.3": result}
        data = rep.to_dict()
        assert data["protocols"]["TLS1.3"]["error_class"] == "tcp-connect"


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

    @pytest.mark.parametrize(
        "target",
        [
            "host:abc", "[::1", "[::1]x:1", "host:0",
            "host:-1", "host:65536", ":443", "",
        ],
    )
    def test_bad_target(self, target):
        from pqaudit.cli import _split_hostport

        with pytest.raises(ValueError):
            _split_hostport(target)

    def test_scan_bad_port_exit2(self, capsys):
        assert main(["scan", "host:abc", "--no-probe"]) == 2

    def test_scan_watchlist_jsonl(self, tmp_path):
        hosts = tmp_path / "hosts.txt"
        hosts.write_text(
            "# comment\n"
            "example.com\n"
            "\n"
            "example.org:8443\n"
        )
        out = tmp_path / "scan.jsonl"
        rc = main([
            "scan", "--watchlist", str(hosts),
            "--no-probe", "--json", str(out),
        ])
        assert rc == 0
        rows = [json.loads(line) for line in out.read_text().splitlines()]
        assert [r["target"] for r in rows] == [
            "example.com:443", "example.org:8443",
        ]


class TestScanPem:
    def test_bad_pem(self):
        cert_dict, findings = scanmod.scan_cert_pem("junk", "t")
        assert cert_dict == {}
        assert findings[0]["rule"] == "CERT-PARSE"

    def test_hostname_mismatch_flagged(self):
        _key, cert = _make_san_cert(
            "www.good.example", ["www.good.example"]
        )
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        _cert_dict, findings = scanmod.scan_cert_pem(
            pem, "evil.example:443"
        )
        assert any(f["rule"] == "CERT-NAME-MISMATCH" for f in findings)

    def test_hostname_match_not_flagged(self):
        _key, cert = _make_san_cert(
            "www.good.example", ["www.good.example"]
        )
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        _cert_dict, findings = scanmod.scan_cert_pem(
            pem, "www.good.example:443"
        )
        assert not any(f["rule"] == "CERT-NAME-MISMATCH" for f in findings)

    def test_wildcard_hostname_matches_one_label(self):
        _key, cert = _make_san_cert(
            "wildcard.example", ["*.good.example"]
        )
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        _cert_dict, findings = scanmod.scan_cert_pem(
            pem, "www.good.example:443"
        )
        assert not any(f["rule"] == "CERT-NAME-MISMATCH" for f in findings)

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


class TestFourthPassRegressions:
    def test_md5_sig_flagged(self):
        import datetime as _dt

        info = certmod.CertInfo(
            subject="s", issuer="i",
            sig_algorithm="md5WithRSAEncryption",
            key_algorithm="RSA", key_size=3072, san_dns=["x.example"],
        )
        certmod._run_checks(None, info, _dt.datetime.now(_dt.timezone.utc))
        assert any(f.rule == "CERT-MD5" and f.severity == "high"
                   for f in info.findings)

    def test_brief_handshake_failure_not_ok(self):
        out = (
            "Protocol version: TLSv1.3\n"
            "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
            "handshake failure\n"
        )
        res = tlsmod._parse_brief(out, "")
        assert not res.ok

    def test_ipv6_connect_arg_bracketed(self):
        assert tlsmod._connect_arg("::1", 8443) == "[::1]:8443"
        assert tlsmod._connect_arg("example.com", 443) == "example.com:443"
        assert scanmod.format_target("::1", 443) == "[::1]:443"

    def test_leading_dash_host_rejected(self, capsys):
        assert main(["scan", "--no-probe", "--", "-evil.example"]) == 2

    def test_scan_json_unwritable_exit2(self, tmp_path):
        out = tmp_path / "nope" / "out.json"
        assert main([
            "scan", "example.com", "--no-probe", "--json", str(out),
        ]) == 2

    def test_cert_json_unwritable_exit2(self, tmp_path):
        key, cert = _make_cert(ca=True)
        cp = tmp_path / "c.pem"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        out = tmp_path / "nope" / "out.json"
        assert main(["cert", str(cp), "--json", str(out)]) == 2


class TestFifthPassRegressions:
    def test_duplicate_extension_does_not_crash(self, monkeypatch):
        _key, cert = _make_cert()
        real_get = cert.extensions.get_extension_for_class

        def dup_get(self, cls, *args, **kwargs):
            if cls is x509.SubjectAlternativeName:
                raise x509.DuplicateExtension(
                    "duplicate", x509.OID_SUBJECT_ALTERNATIVE_NAME)
            return real_get(cls)

        monkeypatch.setattr(
            type(cert.extensions), "get_extension_for_class", dup_get)
        info = certmod.inspect_cert(cert)
        assert info.san_dns == []

    def test_unsupported_public_key_does_not_crash(self, monkeypatch):
        from cryptography.exceptions import UnsupportedAlgorithm

        _key, cert = _make_cert()

        def boom(self):
            raise UnsupportedAlgorithm("unknown key OID")

        monkeypatch.setattr(type(cert), "public_key", boom)
        info = certmod.inspect_cert(cert)
        assert info.key_algorithm != ""
        assert info.days_left is not None

    @pytest.mark.parametrize("err", [
        "error: sslv3 alert no shared cipher",
        "error: sslv3 alert decrypt error",
        "error: sslv3 alert peer did not return a certificate",
    ])
    def test_alert_failures_are_not_success(self, err):
        out = "Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\n"
        res = tlsmod._parse_brief(out, err)
        assert not res.ok

    def test_no_sni_for_ip_literals(self, monkeypatch):
        seen = []

        class FakeProc:
            stdout = ""
            stderr = ""
            returncode = 1

        def fake_run(cmd, **kwargs):
            seen.append(cmd)
            return FakeProc()

        monkeypatch.setattr(tlsmod.subprocess, "run", fake_run)
        tlsmod._s_client("127.0.0.1", 443, [])
        tlsmod._s_client("::1", 443, [])
        tlsmod._s_client("example.com", 443, [])
        assert "-servername" not in seen[0]
        assert "-servername" not in seen[1]
        assert "-servername" in seen[2]


class TestSixthPassRegressions:
    def test_fetch_cert_sends_no_sni_for_ip_literals(self, monkeypatch):
        seen = {}

        class FakeSock:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class FakeSSLSock:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def getpeercert(self, binary_form=False):
                return b""

        class FakeCtx:
            def wrap_socket(self, sock, server_hostname=None):
                seen["sni"] = server_hostname
                return FakeSSLSock()

        monkeypatch.setattr(
            tlsmod.socket, "create_connection",
            lambda addr, timeout=None: FakeSock(),
        )
        monkeypatch.setattr(
            tlsmod.ssl, "create_default_context", lambda: FakeCtx()
        )
        tlsmod.fetch_cert("127.0.0.1", 443)
        assert seen["sni"] is None
        tlsmod.fetch_cert("[::1]", 443)
        assert seen["sni"] is None
        tlsmod.fetch_cert("example.com", 443)
        assert seen["sni"] == "example.com"

    def test_pss_hash_detected_via_hash_object(self):
        from types import SimpleNamespace

        info = certmod.CertInfo(
            subject="s", issuer="i",
            sig_algorithm="rsassa-pss",
            key_algorithm="RSA", key_size=3072, san_dns=["x.example"],
        )
        fake_cert = SimpleNamespace(
            signature_hash_algorithm=hashes.SHA1()
        )
        certmod._run_checks(
            fake_cert, info, dt.datetime.now(dt.timezone.utc)
        )
        assert any(
            f.rule == "CERT-SHA1" and f.severity == "high"
            for f in info.findings
        )


class TestSeventhPassRegressions:
    @staticmethod
    def _cert_with_replaced_oid(cert, old_hex, new_hex):
        der = cert.public_bytes(serialization.Encoding.DER)
        old = bytes.fromhex(old_hex)
        new = bytes.fromhex(new_hex)
        assert old in der
        return x509.load_der_x509_certificate(der.replace(old, new))

    def test_cnsa_aligned_hybrid_group_is_probed_and_ready(self):
        class R:
            def __init__(self, ok):
                self.ok = ok
                self.protocol = "TLSv1.3" if ok else ""
                self.cipher = "TLS_AES_256_GCM_SHA384" if ok else ""
                self.group = ""
                self.verify = ""
                self.error = ""

        assert tlsmod.GROUPS[0] == "SecP384r1MLKEM1024"
        protocols = {
            "TLS1.3": R(True), "TLS1.2": R(False),
            "TLS1.1": R(False), "TLS1.0": R(False),
        }
        findings = scanmod.analyze_protocols(
            protocols, {"SecP384r1MLKEM1024": True}
        )
        assert any(f["rule"] == "TLS-PQC-READY" for f in findings)

    @pytest.mark.parametrize("ch", ["\x00", "\x07", "\x1f", "\x7f"])
    def test_control_characters_in_host_rejected(self, ch):
        from pqaudit.cli import _split_hostport

        with pytest.raises(ValueError):
            _split_hostport("ex" + ch + "ample.com")

    def test_unknown_signature_oid_does_not_crash_inspection(self):
        _key, cert = _make_cert(ca=True)
        # Replace sha256WithRSAEncryption with a same-length unknown OID
        # in both the TBS and outer signatureAlgorithm fields. The bit
        # string no longer carries a meaningful signature, which is fine
        # for an inspection robustness test.
        mutated = self._cert_with_replaced_oid(
            cert,
            "06092a864886f70d01010b",
            "06092a864886f70d010163",
        )
        info = certmod.inspect_cert(mutated)
        assert info.sig_algorithm == "1.2.840.113549.1.1.99"
        assert any(
            f.rule == "CERT-UNKNOWN-SIG" for f in info.findings
        )

    def test_unknown_public_key_oid_is_rendered_as_dotted_decimal(self):
        _key, cert = _make_cert(ca=True)
        mutated = self._cert_with_replaced_oid(
            cert,
            "06092a864886f70d010101",
            "06092a864886f70d010163",
        )
        info = certmod.inspect_cert(mutated)
        assert info.key_algorithm == "1.2.840.113549.1.1.99"

    def test_malformed_san_extension_does_not_crash_inspection(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("a.example")]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        der = cert.public_bytes(serialization.Encoding.DER)
        valid_san = bytes.fromhex("040d300b8209612e6578616d706c65")
        invalid_san = bytes.fromhex("040dff0b8209612e6578616d706c65")
        assert valid_san in der
        mutated = x509.load_der_x509_certificate(
            der.replace(valid_san, invalid_san)
        )
        info = certmod.inspect_cert(mutated)
        assert info.san_dns == []
        assert any(
            f.rule == "CERT-EXTENSION-PARSE" for f in info.findings
        )

    def test_dh_temp_key_has_no_named_group(self):
        # "Server Temp Key: DH, 2048 bits" must not report the bit
        # count as a negotiated group name.
        out = (
            "Protocol : TLSv1.2\n"
            "Cipher : ECDHE-RSA-AES256-GCM-SHA384\n"
            "Server Temp Key: DH, 2048 bits\n"
            "CONNECTION ESTABLISHED\n"
        )
        res = tlsmod._parse_brief(out, "")
        assert res.ok
        assert res.group == ""
        assert tlsmod._normalize_group_value("ECDH, prime256v1, 256 bits") == (
            "prime256v1")

    @pytest.mark.parametrize("san_ips,host", [
        (["1.2.3.4"], "::ffff:1.2.3.4"),
        (["::ffff:1.2.3.4"], "1.2.3.4"),
        (["::ffff:1.2.3.4"], "[::ffff:1.2.3.4]"),
    ])
    def test_ipv4_mapped_ipv6_san_matches_ipv4(self, san_ips, host):
        info = certmod.CertInfo(
            subject="x", issuer="y", san_ips=san_ips)
        assert scanmod.hostname_matches(info, host)


class TestEvidenceHardeningRegressions:
    def test_s_client_detaches_stdin(self, monkeypatch):
        seen = {}

        class FakeProc:
            stdout = ""
            stderr = ""
            returncode = 1

        def fake_run(cmd, **kwargs):
            seen.update(kwargs)
            return FakeProc()

        monkeypatch.setattr(tlsmod.subprocess, "run", fake_run)
        tlsmod._s_client("example.com", 443, [])
        assert seen["stdin"] is tlsmod.subprocess.DEVNULL

    def test_timeout_preserves_partial_handshake_output(self, monkeypatch):
        partial = (
            "CONNECTION ESTABLISHED\n"
            "Protocol version: TLSv1.3\n"
            "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
        )

        def fake_run(cmd, **kwargs):
            raise subprocess.TimeoutExpired(
                cmd, kwargs.get("timeout", 8), output="", stderr=partial
            )

        monkeypatch.setattr(tlsmod.subprocess, "run", fake_run)
        out, err, _rc = tlsmod._s_client("example.com", 443, [])
        res = tlsmod._parse_brief(out, err)
        assert res.ok
        assert res.protocol == "TLSv1.3"

    def test_certificate_text_cannot_forge_connection_marker(self):
        out = "Peer certificate: CN=CONNECTION ESTABLISHED\n"
        res = tlsmod._parse_brief(out, "")
        assert not res.ok

    def test_group_probe_failure_class_is_retained(self, monkeypatch):
        monkeypatch.setattr(tlsmod, "PROTOCOLS", [])
        monkeypatch.setattr(tlsmod, "GROUPS", ["X25519MLKEM768"])
        monkeypatch.setattr(
            tlsmod,
            "fetch_cert_details",
            lambda host, port: tlsmod.CertFetchResult(),
        )

        def fake_s_client(host, port, extra):
            return "", "error: sslv3 alert no shared cipher", 1

        monkeypatch.setattr(tlsmod, "_s_client", fake_s_client)
        tls_rep = tlsmod.probe("example.com", 443)
        result = tls_rep.group_results["X25519MLKEM768"]
        assert result.error_class == "handshake-rejected"

        scan_rep = scanmod.ScanReport(target="example.com:443")
        scan_rep.group_results = tls_rep.group_results
        data = scan_rep.to_dict()
        group_data = data["group_results"]["X25519MLKEM768"]
        assert group_data["error_class"] == "handshake-rejected"

    def test_duplicate_extension_records_a_finding(self, monkeypatch):
        _key, cert = _make_cert()
        real_get = cert.extensions.get_extension_for_class

        def dup_get(self, cls, *args, **kwargs):
            if cls is x509.SubjectAlternativeName:
                raise x509.DuplicateExtension(
                    "duplicate", x509.OID_SUBJECT_ALTERNATIVE_NAME)
            return real_get(cls)

        monkeypatch.setattr(
            type(cert.extensions), "get_extension_for_class", dup_get)
        info = certmod.inspect_cert(cert)
        assert any(
            f.rule == "CERT-DUPLICATE-EXTENSION" for f in info.findings
        )

    def test_cert_file_size_is_bounded(self, tmp_path):
        cp = tmp_path / "huge.pem"
        cp.write_bytes(b"0" * (1024 * 1024 + 1))
        with pytest.raises(certmod.CertError):
            certmod.load_cert(str(cp))


def _scan_snapshot():
    return {
        "schema_version": 1,
        "target": "example.com:443",
        "observed_at": "2026-12-09T00:00:00Z",
        "target_evidence": {
            "input": "example.com",
            "host": "example.com",
            "port": 443,
            "resolved_addresses": ["192.0.2.1"],
            "connected_address": "192.0.2.1",
        },
        "scanner": {
            "pqaudit_version": "0.2.1",
            "python_version": "3.13.0",
            "openssl_version": "OpenSSL 3.6.5",
            "openssl_supported_groups": ["X25519MLKEM768", "X25519"],
        },
        "findings": [],
        "cert": {
            "fingerprint_sha256": "a" * 64,
            "public_key_sha256": "b" * 64,
            "compliance": "flagged",
            "cnsa_status": "not-cnsa-listed",
        },
        "protocols": {
            "TLS1.3": {
                "ok": True,
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "group": "X25519MLKEM768",
                "verify": "OK",
                "error": "",
                "error_class": "",
            },
            "TLS1.0": {
                "ok": False,
                "protocol": "",
                "cipher": "",
                "group": "",
                "verify": "",
                "error": "handshake failure",
                "error_class": "handshake-rejected",
            },
        },
        "groups": {"X25519MLKEM768": True, "X25519": True},
        "group_results": {
            "X25519MLKEM768": {
                "ok": True,
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "group": "X25519MLKEM768",
                "verify": "OK",
                "error": "",
                "error_class": "",
            },
            "X25519": {
                "ok": True,
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "group": "X25519",
                "verify": "OK",
                "error": "",
                "error_class": "",
            },
        },
        "errors": [],
    }


class TestSnapshotCompare:
    def test_compare_detects_regressions_and_context(self):
        from pqaudit.compare import compare_snapshots

        before = _scan_snapshot()
        after = _scan_snapshot()
        after["groups"]["X25519MLKEM768"] = False
        after["group_results"]["X25519MLKEM768"]["ok"] = False
        after["group_results"]["X25519MLKEM768"]["error_class"] = (
            "handshake-rejected"
        )
        after["protocols"]["TLS1.0"]["ok"] = True
        after["scanner"]["openssl_version"] = "OpenSSL other"
        after["target_evidence"]["resolved_addresses"] = ["192.0.2.2"]

        result = compare_snapshots(before, after)
        changes = {c["field"]: c for c in result["changes"]}
        assert result["schema_version"] == 1
        assert changes["groups.X25519MLKEM768"]["direction"] == "regression"
        assert changes["groups.X25519MLKEM768"]["severity"] == "high"
        assert changes["protocols.TLS1.0.ok"]["direction"] == "regression"
        assert result["summary"]["regressions"] == 2
        context_fields = {c["field"] for c in result["context_differences"]}
        assert "scanner.openssl_version" in context_fields
        assert "target_evidence.resolved_addresses" in context_fields

    def test_compare_detects_remediation_without_regression(self):
        from pqaudit.compare import compare_snapshots

        before = _scan_snapshot()
        after = _scan_snapshot()
        before["groups"]["X25519MLKEM768"] = False
        before["group_results"]["X25519MLKEM768"]["ok"] = False
        before["group_results"]["X25519MLKEM768"]["error_class"] = (
            "handshake-rejected"
        )
        before["protocols"]["TLS1.0"]["ok"] = True

        result = compare_snapshots(before, after)
        changes = {c["field"]: c for c in result["changes"]}
        assert changes["groups.X25519MLKEM768"]["direction"] == "remediation"
        assert changes["protocols.TLS1.0.ok"]["direction"] == "remediation"
        assert result["summary"]["regressions"] == 0
        assert result["summary"]["remediations"] == 2

    def test_inconclusive_group_loss_is_not_a_regression(self):
        from pqaudit.compare import compare_snapshots

        before = _scan_snapshot()
        after = _scan_snapshot()
        after["groups"]["X25519MLKEM768"] = False
        after["group_results"]["X25519MLKEM768"]["ok"] = False
        after["group_results"]["X25519MLKEM768"]["error_class"] = "timeout"

        result = compare_snapshots(before, after)
        changes = {c["field"]: c for c in result["changes"]}
        assert changes["groups.X25519MLKEM768"]["direction"] == "changed"
        assert result["summary"]["regressions"] == 0

    def test_inconclusive_group_gain_is_not_a_remediation(self):
        from pqaudit.compare import compare_snapshots

        before = _scan_snapshot()
        after = _scan_snapshot()
        before["groups"]["X25519MLKEM768"] = False
        before["group_results"]["X25519MLKEM768"]["ok"] = False
        before["group_results"]["X25519MLKEM768"]["error_class"] = (
            "dns-resolution"
        )

        result = compare_snapshots(before, after)
        changes = {c["field"]: c for c in result["changes"]}
        assert changes["groups.X25519MLKEM768"]["direction"] == "changed"
        assert result["summary"]["remediations"] == 0

    def test_inconclusive_tls13_loss_is_not_a_regression(self):
        from pqaudit.compare import compare_snapshots

        before = _scan_snapshot()
        after = _scan_snapshot()
        after["protocols"]["TLS1.3"]["ok"] = False
        after["protocols"]["TLS1.3"]["error_class"] = "timeout"

        result = compare_snapshots(before, after)
        changes = {c["field"]: c for c in result["changes"]}
        assert changes["protocols.TLS1.3.ok"]["direction"] == "changed"
        assert result["summary"]["regressions"] == 0

    def test_compare_cli_writes_json_and_returns_one_on_regression(self, tmp_path):
        before = _scan_snapshot()
        after = _scan_snapshot()
        after["groups"]["X25519MLKEM768"] = False
        after["group_results"]["X25519MLKEM768"]["ok"] = False
        after["group_results"]["X25519MLKEM768"]["error_class"] = (
            "handshake-rejected"
        )
        before_path = tmp_path / "before.json"
        after_path = tmp_path / "after.json"
        out = tmp_path / "compare.json"
        before_path.write_text(json.dumps(before))
        after_path.write_text(json.dumps(after))

        rc = main([
            "compare", str(before_path), str(after_path),
            "--json", str(out),
        ])
        assert rc == 1
        payload = json.loads(out.read_text())
        assert payload["summary"]["regressions"] == 1

    def test_compare_cli_returns_zero_without_regression(self, tmp_path):
        before_path = tmp_path / "before.json"
        after_path = tmp_path / "after.json"
        before_path.write_text(json.dumps(_scan_snapshot()))
        after_path.write_text(json.dumps(_scan_snapshot()))

        assert main(["compare", str(before_path), str(after_path)]) == 0

    def test_compare_rejects_mismatched_targets(self, tmp_path):
        before = _scan_snapshot()
        after = _scan_snapshot()
        after["target"] = "other.example:443"
        before_path = tmp_path / "before.json"
        after_path = tmp_path / "after.json"
        before_path.write_text(json.dumps(before))
        after_path.write_text(json.dumps(after))

        assert main(["compare", str(before_path), str(after_path)]) == 2

    def test_compare_rejects_boolean_schema_version(self, tmp_path):
        before = _scan_snapshot()
        before["schema_version"] = True
        before_path = tmp_path / "before.json"
        after_path = tmp_path / "after.json"
        before_path.write_text(json.dumps(before))
        after_path.write_text(json.dumps(_scan_snapshot()))

        assert main(["compare", str(before_path), str(after_path)]) == 2

    def test_compare_rejects_oversized_report(self, tmp_path):
        before_path = tmp_path / "before.json"
        after_path = tmp_path / "after.json"
        before_path.write_text(
            json.dumps(_scan_snapshot()) + " " * (1024 * 1024)
        )
        after_path.write_text(json.dumps(_scan_snapshot()))

        assert main(["compare", str(before_path), str(after_path)]) == 2

    def test_compare_rejects_non_utf8_report(self, tmp_path):
        before_path = tmp_path / "before.json"
        after_path = tmp_path / "after.json"
        before_path.write_bytes(b"\xff\xfe\x00")
        after_path.write_text(json.dumps(_scan_snapshot()))

        assert main(["compare", str(before_path), str(after_path)]) == 2

    def test_mixed_scalar_context_lists_do_not_crash(self):
        from pqaudit.compare import compare_snapshots

        before = _scan_snapshot()
        after = _scan_snapshot()
        before["target_evidence"]["resolved_addresses"] = ["192.0.2.1", 2]
        after["target_evidence"]["resolved_addresses"] = ["192.0.2.1", 2]

        result = compare_snapshots(before, after)
        assert result["summary"]["context_differences"] == 0

    @pytest.mark.parametrize("old,new,direction", [
        ("flagged", "pqc", "remediation"),
        ("pqc", "flagged", "regression"),
    ])
    def test_certificate_compliance_transition_direction(self, old, new, direction):
        from pqaudit.compare import compare_snapshots

        before = _scan_snapshot()
        after = _scan_snapshot()
        before["cert"]["compliance"] = old
        after["cert"]["compliance"] = new

        result = compare_snapshots(before, after)
        changes = {c["field"]: c for c in result["changes"]}
        assert changes["cert.compliance"]["direction"] == direction

    @pytest.mark.parametrize("path,value", [
        (("protocols", "TLS1.3"), True),
        (("cert",), []),
        (("findings",), {}),
        (("groups", "X25519MLKEM768"), "yes"),
    ])
    def test_compare_rejects_malformed_report_sections(self, tmp_path, path, value):
        before = _scan_snapshot()
        target = before
        for part in path[:-1]:
            target = target[part]
        target[path[-1]] = value
        before_path = tmp_path / "before.json"
        after_path = tmp_path / "after.json"
        before_path.write_text(json.dumps(before))
        after_path.write_text(json.dumps(_scan_snapshot()))

        assert main(["compare", str(before_path), str(after_path)]) == 2
