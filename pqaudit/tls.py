"""TLS probing via openssl s_client subprocess."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import subprocess
from dataclasses import dataclass, field

OPENSSL = "openssl"
PROBE_TIMEOUT = 8

# (label, s_client version flag or None for default)
PROTOCOLS = [
    ("TLS1.3", "-tls1_3"),
    ("TLS1.2", "-tls1_2"),
    ("TLS1.1", "-tls1_1"),
    ("TLS1.0", "-tls1"),
]

# Groups probed for post-quantum readiness, most preferred first.
GROUPS = [
    "SecP384r1MLKEM1024",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "X25519",
    "P-256",
    "P-384",
    "P-521",
]

# openssl prints curve names that differ from the -groups spelling
# (P-256 negotiates as prime256v1). Aliases are matched as whole
# tokens so X25519 does not match X25519MLKEM768.
_GROUP_ALIASES = {
    "SecP384r1MLKEM1024": {"secp384r1mlkem1024", "p384mlkem1024"},
    "X25519MLKEM768": {"x25519mlkem768"},
    "SecP256r1MLKEM768": {"secp256r1mlkem768", "p256mlkem768"},
    "X25519": {"x25519"},
    "P-256": {"p-256", "prime256v1", "secp256r1"},
    "P-384": {"p-384", "secp384r1"},
    "P-521": {"p-521", "secp521r1"},
}


@dataclass
class ProbeResult:
    ok: bool
    protocol: str = ""
    cipher: str = ""
    group: str = ""
    verify: str = ""
    error: str = ""


@dataclass
class TlsReport:
    host: str
    port: int
    protocols: dict[str, ProbeResult] = field(default_factory=dict)
    groups: dict[str, bool] = field(default_factory=dict)
    cert_pem: str = ""
    cert_error: str = ""


def _connect_arg(host: str, port: int) -> str:
    # openssl expects bracketed IPv6 literals in host:port form.
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _s_client(host: str, port: int, extra: list[str]) -> tuple[str, str, int]:
    cmd = [OPENSSL, "s_client", "-connect", _connect_arg(host, port)]
    # SNI carries a DNS hostname. Sending an IP literal as server_name
    # makes some servers reject the ClientHello or select a vhost cert;
    # the Python fetch path likewise sends no SNI for IP endpoints.
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ipaddress.ip_address(bare)
    except ValueError:
        cmd += ["-servername", host]
    cmd += ["-brief", *extra]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=PROBE_TIMEOUT
        )
        return proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        return "", "timeout", -1
    except OSError as exc:
        return "", str(exc), -1


def _normalize_group_value(value: str) -> str:
    parts = [part.strip() for part in value.split(",") if part.strip()]
    if len(parts) >= 2 and parts[0].upper() == "ECDH":
        return parts[1]
    if len(parts) >= 2 and parts[0].upper() == "DH":
        # "DH, 2048 bits" carries no named group; reporting the bit
        # count as a group would poison the group-name check.
        return ""
    return parts[0] if parts else ""


def _parse_brief(out: str, err: str) -> ProbeResult:
    res = ProbeResult(ok=False)
    text = out + "\n" + err
    m = re.search(r"Protocol(?:\s+version)?\s*:\s*(\S+)", text, re.IGNORECASE)
    if m:
        res.protocol = m.group(1)
    m = re.search(r"(?:Ciphersuite|Cipher)\s*:\s*(\S+)", text, re.IGNORECASE)
    if m:
        res.cipher = m.group(1)
    m = re.search(r"Negotiated\s+TLS1\.3\s+group\s*:\s*([^,\n]+)", text, re.IGNORECASE)
    if not m:
        m = re.search(r"(?:Peer|Server) Temp Key\s*:\s*([^\n]+)", text, re.IGNORECASE)
    if m:
        res.group = _normalize_group_value(m.group(1).strip())
    m = re.search(r"Verification(?:\s+error)?\s*:\s*([^\n]+)", text, re.IGNORECASE)
    if m:
        res.verify = m.group(1).strip()
    low = text.lower()
    failed = (
        "handshake failure" in low
        or "handshake_failure" in low
        or "no protocols available" in low
        or "wrong version number" in low
        or "alert protocol version" in low
        or "tlsv1 alert" in low
        or "sslv3 alert" in low
        or "ssl alert" in low
        or "alert number" in low
        or "no shared cipher" in low
        or "peer did not return a certificate" in low
        or "decrypt error" in low
        or "unsupported protocol" in low
    )
    if "CONNECTION ESTABLISHED" in text and not failed:
        res.ok = True
    elif failed:
        res.error = "handshake rejected"
    elif res.protocol and res.cipher:
        # Older -brief output may omit CONNECTION ESTABLISHED. A
        # protocol line alone is not proof of a completed handshake.
        res.ok = True
    else:
        res.error = (err.strip().splitlines() or ["unknown"])[-1][:160]
    return res


def fetch_cert(host: str, port: int) -> tuple[str, str]:
    """Return (pem_chain, error)."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
        # Same rule as _s_client: SNI carries a DNS hostname, never an
        # IP literal. Some servers reject an IP in server_name.
        try:
            ipaddress.ip_address(bare)
            sni = None
        except ValueError:
            sni = bare
        with socket.create_connection((bare, port), timeout=PROBE_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as ss:
                der = ss.getpeercert(binary_form=True)
        if not der:
            return "", "no peer cert"
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        cert = x509.load_der_x509_certificate(der)
        return (
            cert.public_bytes(serialization.Encoding.PEM).decode(),
            "",
        )
    except Exception as exc:  # noqa: BLE001 - report any TLS failure
        return "", str(exc)[:200]


def probe(host: str, port: int = 443) -> TlsReport:
    report = TlsReport(host=host, port=port)
    report.cert_pem, report.cert_error = fetch_cert(host, port)

    for label, flag in PROTOCOLS:
        out, err, _rc = _s_client(host, port, [flag] if flag else [])
        report.protocols[label] = _parse_brief(out, err)

    for group in GROUPS:
        # ML-KEM hybrids are TLS 1.3-only. Offering a single group means
        # the client supports nothing else, so a completed handshake
        # implies the server selected it; the parsed group name is a
        # sanity check for middleboxes that rewrite the handshake.
        out, err, _rc = _s_client(
            host, port, ["-tls1_3", "-groups", group]
        )
        res = _parse_brief(out, err)
        if res.ok and res.group:
            tokens = {
                t for t in re.split(r"[^a-z0-9]+", res.group.lower()) if t
            }
            aliases = _GROUP_ALIASES.get(group, {group.lower()})
            report.groups[group] = bool(tokens & aliases)
        else:
            report.groups[group] = res.ok
    return report
