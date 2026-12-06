"""X.509 certificate parsing and policy checks."""

from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa

WEAK_SIG_HASHES = {hashes.SHA1}
MIN_RSA_BITS = 2048
MIN_EC_BITS = 224
EXPIRY_WARN_DAYS = 30


class CertError(Exception):
    pass


@dataclass
class Finding:
    rule: str
    severity: str
    message: str


@dataclass
class CertInfo:
    subject: str
    issuer: str
    san_dns: list[str] = field(default_factory=list)
    san_ips: list[str] = field(default_factory=list)
    not_before: dt.datetime | None = None
    not_after: dt.datetime | None = None
    days_left: int | None = None
    seconds_left: float | None = None
    sig_algorithm: str = ""
    key_algorithm: str = ""
    key_size: int = 0
    self_signed: bool = False
    is_ca: bool = False
    findings: list[Finding] = field(default_factory=list)


def load_cert(path: str) -> CertInfo:
    p = Path(path)
    data = p.read_bytes()
    try:
        cert = x509.load_pem_x509_certificate(data)
    except ValueError:
        cert = x509.load_der_x509_certificate(data)
    return inspect_cert(cert)


def inspect_pem(pem: str) -> CertInfo:
    return inspect_cert(x509.load_pem_x509_certificate(pem.encode()))


def inspect_cert(cert: x509.Certificate) -> CertInfo:
    info = CertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        sig_algorithm=getattr(
            cert.signature_algorithm_oid, "_name",
            str(cert.signature_algorithm_oid),
        ),
        self_signed=cert.subject == cert.issuer,
    )

    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        info.san_dns = list(san.get_values_for_type(x509.DNSName))
        info.san_ips = [
            str(ip)
            for ip in san.get_values_for_type(x509.IPAddress)
        ]
    except x509.ExtensionNotFound:
        pass

    try:
        bc = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        )
        info.is_ca = bool(bc.value.ca)
    except x509.ExtensionNotFound:
        pass

    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        info.key_algorithm = "RSA"
        info.key_size = pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        info.key_algorithm = f"EC-{pub.curve.name}"
        info.key_size = pub.curve.key_size
    else:
        info.key_algorithm = type(pub).__name__

    now = dt.datetime.now(dt.timezone.utc)
    nb = cert.not_valid_before_utc
    na = cert.not_valid_after_utc
    info.not_before = nb
    info.not_after = na
    info.days_left = (na - now).days
    info.seconds_left = (na - now).total_seconds()

    _run_checks(cert, info, now)
    return info


def _run_checks(cert, info: CertInfo, now) -> None:
    f = info.findings.append
    if info.not_before is not None and info.not_before > now:
        f(Finding("CERT-NOT-YET-VALID", "high", "certificate not yet valid"))
    seconds_left = info.seconds_left
    if seconds_left is None and info.days_left is not None:
        seconds_left = info.days_left * 86400
    if seconds_left is not None:
        if seconds_left < 0:
            f(Finding("CERT-EXPIRED", "high", "certificate expired"))
        elif seconds_left < EXPIRY_WARN_DAYS * 86400:
            f(
                Finding(
                    "CERT-EXPIRING",
                    "medium",
                    f"expires in {info.days_left} days",
                )
            )
    if info.self_signed and not info.is_ca:
        f(Finding("CERT-SELF-SIGNED", "medium", "self-signed leaf cert"))
    if info.sig_algorithm and "sha1" in info.sig_algorithm.lower():
        f(Finding("CERT-SHA1", "high", "SHA-1 signature algorithm"))
    if info.key_algorithm == "RSA" and info.key_size < MIN_RSA_BITS:
        f(
            Finding(
                "CERT-WEAK-KEY",
                "high",
                f"RSA-{info.key_size} below {MIN_RSA_BITS}",
            )
        )
    if info.key_algorithm.startswith("EC") and info.key_size < MIN_EC_BITS:
        f(
            Finding(
                "CERT-WEAK-KEY",
                "high",
                f"{info.key_algorithm} below {MIN_EC_BITS} bits",
            )
        )
    # Deprecated curves: only flag named weak ones; Curve25519 is fine.
    if "secp192" in info.key_algorithm.lower() or "secp160" in info.key_algorithm.lower():
        f(Finding("CERT-DEPRECATED-CURVE", "high", info.key_algorithm))
