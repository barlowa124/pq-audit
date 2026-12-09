"""X.509 certificate parsing and policy checks."""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed25519,
    ed448,
    padding,
    rsa,
)

WEAK_SIG_HASHES = {hashes.SHA1}
MIN_RSA_BITS = 2048
MIN_EC_BITS = 224
EXPIRY_WARN_DAYS = 30
MAX_CERT_BYTES = 1024 * 1024

# NIST CSOR arcs for FIPS 203/204/205 algorithms. Dotted-decimal OID to
# display name; covers pure, pre-hash, and ML-KEM registrations.
_PQC_SIG_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
    "2.16.840.1.101.3.4.3.32": "HashML-DSA-44-SHA512",
    "2.16.840.1.101.3.4.3.33": "HashML-DSA-65-SHA512",
    "2.16.840.1.101.3.4.3.34": "HashML-DSA-87-SHA512",
}
_PQC_KEY_OIDS = {
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
_KEY_USAGE_ATTRS = (
    "digital_signature",
    "content_commitment",
    "key_encipherment",
    "data_encipherment",
    "key_agreement",
    "key_cert_sign",
    "crl_sign",
    "encipher_only",
    "decipher_only",
)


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
    fingerprint_sha256: str = ""
    public_key_sha256: str = ""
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
    key_usage: list[str] = field(default_factory=list)
    extended_key_usage: list[str] = field(default_factory=list)
    name_constraints: str = ""
    pqc_signature: str = ""
    pqc_key: str = ""
    findings: list[Finding] = field(default_factory=list)


def load_cert(path: str) -> CertInfo:
    p = Path(path)
    with p.open("rb") as fh:
        data = fh.read(MAX_CERT_BYTES + 1)
    if len(data) > MAX_CERT_BYTES:
        raise CertError(f"certificate file exceeds {MAX_CERT_BYTES} byte cap")
    try:
        cert = x509.load_pem_x509_certificate(data)
    except ValueError:
        cert = x509.load_der_x509_certificate(data)
    return inspect_cert(cert)


def inspect_pem(pem: str) -> CertInfo:
    return inspect_cert(x509.load_pem_x509_certificate(pem.encode()))



def _oid_dotted(oid) -> str:
    """Return the dotted-decimal form of an OID object."""
    if oid is None:
        return ""
    return getattr(oid, "dotted_string", str(oid))


def _oid_display(oid) -> str:
    """Human-readable OID name, falling back to dotted decimal."""
    if oid is None:
        return ""
    name = getattr(oid, "_name", "")
    if name and name != "Unknown OID":
        return name
    return _oid_dotted(oid)


def _extension_value(cert, extclass, info: CertInfo):
    """Read an extension value without letting malformed DER abort inspection."""
    try:
        return cert.extensions.get_extension_for_class(extclass).value
    except x509.ExtensionNotFound:
        return None
    except x509.DuplicateExtension:
        info.findings.append(
            Finding(
                "CERT-DUPLICATE-EXTENSION",
                "medium",
                f"duplicate {extclass.__name__} extension",
            )
        )
        return None
    except (ValueError, UnsupportedAlgorithm):
        info.findings.append(
            Finding(
                "CERT-EXTENSION-PARSE",
                "medium",
                f"could not parse {extclass.__name__} extension",
            )
        )
        return None

def _self_signature_verifies(cert: x509.Certificate) -> bool:
    """Verify the certificate signature with its own subject public key."""
    try:
        pub = cert.public_key()
    except Exception:  # noqa: BLE001 - unsupported key OID
        return False
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            hash_alg = cert.signature_hash_algorithm
            if hash_alg is None:
                return False
            pad = cert.signature_algorithm_parameters
            if pad is None:
                pad = padding.PKCS1v15()
            pub.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                pad,
                hash_alg,
            )
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            hash_alg = cert.signature_hash_algorithm
            if hash_alg is None:
                return False
            pub.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(hash_alg),
            )
        elif isinstance(pub, dsa.DSAPublicKey):
            hash_alg = cert.signature_hash_algorithm
            if hash_alg is None:
                return False
            pub.verify(cert.signature, cert.tbs_certificate_bytes, hash_alg)
        elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            pub.verify(cert.signature, cert.tbs_certificate_bytes)
        elif type(pub).__name__.startswith(("MLDSA", "SLHDSA")):
            pub.verify(cert.signature, cert.tbs_certificate_bytes)
        else:
            return False
    except (InvalidSignature, TypeError, ValueError, UnsupportedAlgorithm):
        return False
    return True


def certificate_fingerprint_sha256(cert: x509.Certificate) -> str:
    try:
        return cert.fingerprint(hashes.SHA256()).hex()
    except (TypeError, ValueError, UnsupportedAlgorithm):
        return ""


def public_key_fingerprint_sha256(cert: x509.Certificate) -> str:
    try:
        pub = cert.public_key()
    except Exception:  # noqa: BLE001 - unsupported key OID
        return ""
    try:
        der = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except (NotImplementedError, TypeError, ValueError):
        return ""
    return hashlib.sha256(der).hexdigest()


def inspect_cert(cert: x509.Certificate) -> CertInfo:
    info = CertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        fingerprint_sha256=certificate_fingerprint_sha256(cert),
        public_key_sha256=public_key_fingerprint_sha256(cert),
        sig_algorithm=_oid_display(cert.signature_algorithm_oid),
        self_signed=(
            cert.subject == cert.issuer and _self_signature_verifies(cert)
        ),
    )

    san = _extension_value(cert, x509.SubjectAlternativeName, info)
    if san is not None:
        info.san_dns = list(san.get_values_for_type(x509.DNSName))
        info.san_ips = [
            str(ip)
            for ip in san.get_values_for_type(x509.IPAddress)
        ]

    bc = _extension_value(cert, x509.BasicConstraints, info)
    if bc is not None:
        info.is_ca = bool(bc.ca)

    ku = _extension_value(cert, x509.KeyUsage, info)
    if ku is not None:
        info.key_usage = [
            a for a in _KEY_USAGE_ATTRS[:7] if getattr(ku, a, False)
        ]
        # encipher_only/decipher_only raise unless key_agreement is set.
        if ku.key_agreement:
            for a in _KEY_USAGE_ATTRS[7:]:
                if getattr(ku, a, False):
                    info.key_usage.append(a)

    eku = _extension_value(cert, x509.ExtendedKeyUsage, info)
    if eku is not None:
        info.extended_key_usage = [_oid_display(o) for o in eku]

    nc = _extension_value(cert, x509.NameConstraints, info)
    if nc is not None:
        parts = []
        if nc.permitted_subtrees:
            parts.append(
                f"permitted={len(nc.permitted_subtrees)}"
            )
        if nc.excluded_subtrees:
            parts.append(f"excluded={len(nc.excluded_subtrees)}")
        info.name_constraints = ",".join(parts)

    sig_oid = _oid_dotted(cert.signature_algorithm_oid)
    info.pqc_signature = _PQC_SIG_OIDS.get(sig_oid, "")
    if not info.pqc_signature:
        name = getattr(cert.signature_algorithm_oid, "_name", "")
        low = name.lower()
        if "ml-dsa" in low or "slh-dsa" in low:
            info.pqc_signature = name

    try:
        pub = cert.public_key()
    except Exception:  # noqa: BLE001 - unsupported key OID
        pub = None
    key_oid = _oid_dotted(
        getattr(cert, "public_key_algorithm_oid", None)
    )
    if key_oid in _PQC_KEY_OIDS:
        info.pqc_key = _PQC_KEY_OIDS[key_oid]
    elif key_oid in _PQC_SIG_OIDS:
        info.pqc_key = _PQC_SIG_OIDS[key_oid]
    pub_type = type(pub).__name__ if pub is not None else ""
    if pub is None:
        info.key_algorithm = key_oid or "unknown"
    elif isinstance(pub, rsa.RSAPublicKey):
        info.key_algorithm = "RSA"
        info.key_size = pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        info.key_algorithm = f"EC-{pub.curve.name}"
        info.key_size = pub.curve.key_size
    else:
        info.key_algorithm = pub_type
        # ML-DSA/ML-KEM public key classes carry the parameter set in
        # the type name, e.g. MLDSA65PublicKey, MLKEM1024PublicKey.
        compact = pub_type.replace("PublicKey", "")
        for prefix, label in (("MLDSA", "ML-DSA-"), ("MLKEM", "ML-KEM-")):
            if compact.startswith(prefix):
                param = compact[len(prefix):]
                info.pqc_key = f"{label}{param}"
                info.key_algorithm = info.pqc_key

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
    sha1_reported = md5_reported = False
    if info.sig_algorithm and "sha1" in info.sig_algorithm.lower():
        f(Finding("CERT-SHA1", "high", "SHA-1 signature algorithm"))
        sha1_reported = True
    if info.sig_algorithm and "md5" in info.sig_algorithm.lower():
        f(Finding("CERT-MD5", "high", "MD5 signature algorithm"))
        md5_reported = True
    # OID display names hide the hash for parameterized schemes
    # (RSASSA-PSS carries no hash choice in its name). Ask the
    # cryptography object directly when one is available. Unknown
    # signature algorithms must not make inspection fail.
    hash_alg = None
    if cert is not None:
        try:
            hash_alg = cert.signature_hash_algorithm
        except (UnsupportedAlgorithm, ValueError):
            f(
                Finding(
                    "CERT-UNKNOWN-SIG",
                    "medium",
                    f"unrecognized signature algorithm {info.sig_algorithm}",
                )
            )
    if isinstance(hash_alg, hashes.SHA1) and not sha1_reported:
        f(Finding("CERT-SHA1", "high", "SHA-1 signature algorithm"))
    elif isinstance(hash_alg, hashes.MD5) and not md5_reported:
        f(Finding("CERT-MD5", "high", "MD5 signature algorithm"))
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
    if info.pqc_signature:
        f(
            Finding(
                "CERT-PQC-SIG",
                "info",
                f"post-quantum signature algorithm {info.pqc_signature}",
            )
        )
    if info.pqc_key:
        f(
            Finding(
                "CERT-PQC-KEY",
                "info",
                f"post-quantum key algorithm {info.pqc_key}",
            )
        )
    if info.is_ca and info.key_usage and "key_cert_sign" not in info.key_usage:
        f(
            Finding(
                "CERT-CA-NO-CERT-SIGN",
                "high",
                "CA certificate keyUsage lacks keyCertSign",
            )
        )
    if info.is_ca and info.extended_key_usage:
        f(
            Finding(
                "CERT-CA-EKU",
                "low",
                "CA certificate carries extendedKeyUsage",
            )
        )
    if not info.is_ca and not info.san_dns and not info.san_ips:
        f(
            Finding(
                "CERT-NO-SAN",
                "medium",
                "non-CA certificate has no subjectAltName",
            )
        )
