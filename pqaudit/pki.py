"""Certificate chain building and path validation.

Wraps cryptography.x509.verification (rust-based path validation with
name constraints, EKU, and validity enforcement) plus PEM bundle
loading and trust-store assembly.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import verification

from . import cert as certmod

CERT_SUFFIXES = {".pem", ".crt", ".cer", ".der"}


class ChainError(Exception):
    pass


@dataclass
class ChainResult:
    ok: bool
    subject: str = ""
    chain: list[str] = field(default_factory=list)
    depth: int = 0
    error: str = ""
    leaf_fingerprint_sha256: str = ""
    leaf_public_key_sha256: str = ""
    chain_fingerprints_sha256: list[str] = field(default_factory=list)
    chain_public_key_sha256: list[str] = field(default_factory=list)


def load_pem_certs(data: bytes, salvage: bool = False) -> list[x509.Certificate]:
    """Load every certificate in a PEM or single DER blob.

    Strict by default: a corrupt block fails the whole load, which
    matters for chain bundles where a dropped intermediate would
    silently change validation. With ``salvage``, parseable blocks
    load and corrupt ones are skipped; trust-store directories use
    that mode so one bad block cannot discard a file's valid roots.
    """
    certs: list[x509.Certificate] = []
    if b"-----BEGIN CERTIFICATE-----" in data:
        rest = data
        while True:
            start = rest.find(b"-----BEGIN CERTIFICATE-----")
            if start == -1:
                break
            end = rest.find(b"-----END CERTIFICATE-----", start)
            if end == -1:
                if salvage:
                    break
                raise ChainError("unterminated PEM certificate block")
            end += len(b"-----END CERTIFICATE-----")
            block = rest[start:end]
            try:
                certs.append(x509.load_pem_x509_certificate(block))
            except ValueError:
                if not salvage:
                    raise
            rest = rest[end:]
    else:
        certs.append(x509.load_der_x509_certificate(data))
    if not certs:
        raise ChainError("no certificates found")
    return certs


def load_cert_file(path: str | Path, salvage: bool = False) -> list[x509.Certificate]:
    p = Path(path)
    if not p.exists():
        raise ChainError(f"no such file: {path}")
    return load_pem_certs(p.read_bytes(), salvage=salvage)


def load_root_dir(path: str | Path) -> list[x509.Certificate]:
    """Load every parseable certificate under a directory."""
    roots: list[x509.Certificate] = []
    for p in sorted(Path(path).rglob("*")):
        if not p.is_file() or p.suffix.lower() not in CERT_SUFFIXES:
            continue
        try:
            roots.extend(load_cert_file(p, salvage=True))
        except (ChainError, ValueError, OSError):
            continue
    if not roots:
        raise ChainError(f"no certificates found under {path}")
    return roots


def default_roots() -> list[x509.Certificate]:
    """System roots via certifi when installed."""
    try:
        import certifi
    except ImportError as exc:
        raise ChainError(
            "certifi not installed; pass --root or --ca-dir"
        ) from exc
    return load_pem_certs(Path(certifi.where()).read_bytes())


def collect_roots(
    root_files: list[str], ca_dirs: list[str], use_system: bool
) -> list[x509.Certificate]:
    roots: list[x509.Certificate] = []
    for f in root_files:
        roots.extend(load_cert_file(f))
    for d in ca_dirs:
        roots.extend(load_root_dir(d))
    if use_system:
        roots.extend(default_roots())
    # Deduplicate on DER encoding.
    seen: set[bytes] = set()
    uniq = []
    for c in roots:
        der = c.public_bytes(serialization.Encoding.DER)
        if der not in seen:
            seen.add(der)
            uniq.append(c)
    if not uniq:
        raise ChainError("no trust anchors supplied")
    return uniq


def _verification_ip(value) -> verification.IPAddress:
    ip = ipaddress.ip_address(value)
    mapped = getattr(ip, "ipv4_mapped", None)
    return verification.IPAddress(mapped if mapped is not None else ip)


def _subject_for(
    cert: x509.Certificate, name: str | None
) -> verification.Subject:
    if name:
        # Accept bracketed IPv6 literals, matching scan target syntax.
        candidate = name.strip()
        if candidate.startswith("[") and candidate.endswith("]"):
            candidate = candidate[1:-1]
        try:
            return _verification_ip(candidate)
        except ValueError:
            pass
        try:
            return verification.DNSName(candidate)
        except ValueError as exc:
            raise ChainError(f"invalid expected name {name!r}") from exc
    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        dns = san.get_values_for_type(x509.DNSName)
        if dns:
            return verification.DNSName(dns[0])
        ips = san.get_values_for_type(x509.IPAddress)
        if ips:
            return _verification_ip(ips[0])
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
        # A malformed SAN must not abort subject derivation; fall
        # through to the CN instead of leaking a raw parse error.
        pass
    cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    if cn:
        try:
            return verification.IPAddress(ipaddress.ip_address(cn[0].value))
        except ValueError:
            pass
        try:
            return verification.DNSName(cn[0].value)
        except ValueError:
            pass
    raise ChainError(
        "leaf has no DNS/IP SAN or CN; pass --name to set expected name"
    )


def verify_chain(
    leaf: x509.Certificate,
    intermediates: list[x509.Certificate],
    roots: list[x509.Certificate],
    name: str | None = None,
    for_client: bool = False,
    at_time: dt.datetime | None = None,
) -> ChainResult:
    """Validate leaf against roots. Returns ChainResult, never raises
    on path-validation failure (VerificationError becomes error text)."""
    subject = None if for_client else _subject_for(leaf, name)
    builder = verification.PolicyBuilder().store(verification.Store(roots))
    if at_time is not None:
        builder = builder.time(at_time)
    verifier = (
        builder.build_client_verifier()
        if for_client
        else builder.build_server_verifier(subject)
    )
    try:
        verified = verifier.verify(leaf, intermediates)
        chain = getattr(verified, "chain", verified)
    except verification.VerificationError as exc:
        return ChainResult(
            ok=False,
            subject=leaf.subject.rfc4514_string(),
            error=str(exc),
            leaf_fingerprint_sha256=certmod.certificate_fingerprint_sha256(leaf),
            leaf_public_key_sha256=certmod.public_key_fingerprint_sha256(leaf),
        )
    return ChainResult(
        ok=True,
        subject=leaf.subject.rfc4514_string(),
        chain=[c.subject.rfc4514_string() for c in chain],
        depth=len(chain),
        leaf_fingerprint_sha256=certmod.certificate_fingerprint_sha256(leaf),
        leaf_public_key_sha256=certmod.public_key_fingerprint_sha256(leaf),
        chain_fingerprints_sha256=[
            certmod.certificate_fingerprint_sha256(c) for c in chain
        ],
        chain_public_key_sha256=[
            certmod.public_key_fingerprint_sha256(c) for c in chain
        ],
    )
