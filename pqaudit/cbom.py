"""CBOM-style cryptographic inventory of a directory tree.

Walks a root, classifies files into certificates, private keys,
configuration files, and binaries, then extracts algorithm and
protocol material into a Cryptographic Bill of Materials JSON
document plus policy findings.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding

from . import cert as certmod

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".hg", ".svn"}
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_BINARY_BYTES = 64 * 1024 * 1024

CERT_EXTS = {".pem", ".crt", ".cer", ".der"}
KEY_EXTS = {".key", ".pem", ".p12", ".pfx"}
CONFIG_EXTS = {
    ".cnf", ".conf", ".cfg", ".ini", ".json", ".yaml", ".yml",
    ".toml", ".env", ".properties", ".tf", ".hcl",
}
BINARY_EXTS = {".so", ".dll", ".exe", ".dylib", ".a", ".bin", ".war"}

# Deprecated protocol tokens that appear in TLS configs.
_DEPRECATED_PROTO_RE = re.compile(
    r"\b(SSLv[23]|TLSv?1\.0|TLSv?1\.1|TLSv1(?!\.\d)|"
    r"TLS1[._]0|TLS1[._]1|DTLSv?1\.0)\b",
    re.IGNORECASE,
)
_PROTOCOL_DIRECTIVE_RE = re.compile(
    r"(?:ssl_protocols|ssl_min_protocol|ssl_max_protocol|min_version|"
    r"max_version|MinProtocol|MaxProtocol)\s*[= ]+\s*([^;\n]+)",
    re.IGNORECASE,
)
_CIPHER_RE = re.compile(
    r"(?:ssl_ciphers|ciphersuites?|cipher_string|CipherString)"
    r"\s*[= ]+\s*([^;\n]+)",
    re.IGNORECASE,
)
_GROUP_RE = re.compile(
    r"(?:ssl_conf_command[^;\n]*Groups|ssl_ecdh_curve|groups|"
    r"supported_groups|NamedGroup)\s*[= ]+\s*([^;\n]+)",
    re.IGNORECASE,
)
_CERTFILE_RE = re.compile(
    r"(?:ssl_certificate|ssl_certificate_key|certfile|keyfile|"
    r"certificate|private_key)\s*[= ]+\s*([^;\n]+)",
    re.IGNORECASE,
)

_WEAK_CIPHER_RE = re.compile(
    r"(?i)(NULL|EXPORT|RC4|DES40|MD5|anon\b|eNULL)",
)

# Binary fingerprints: (regex on raw bytes, library name, min version
# tuple or None). Versions are compared as tuples of ints.
_LIB_FINGERPRINTS = [
    (re.compile(rb"OpenSSL\s+(\d+\.\d+\.\d+[a-zA-Z]?)"), "OpenSSL"),
    (re.compile(rb"BoringSSL"), "BoringSSL"),
    (re.compile(rb"AWS-LC"), "AWS-LC"),
    (re.compile(rb"libsodium"), "libsodium"),
    (re.compile(rb"wolfSSL"), "wolfSSL"),
    (re.compile(rb"mbedTLS|mbedtls"), "mbedTLS"),
    (re.compile(rb"liboqs"), "liboqs"),
]
# (regex, display label) pairs scanned in binary contents.
_PQ_MARKERS = [
    (re.compile(rb"ML-KEM-?(768|1024|512)?"), "ML-KEM"),
    (re.compile(rb"ML-DSA-?(44|65|87)?"), "ML-DSA"),
    (re.compile(rb"SLH-DSA|XMSS"), "hash-based signature"),
    (re.compile(rb"X25519MLKEM768|SecP256r1MLKEM768"), "hybrid TLS group"),
    (re.compile(rb"Kyber"), "Kyber (pre-standard name)"),
]


@dataclass
class Asset:
    path: str
    kind: str  # certificate | private-key | config | binary
    name: str
    properties: dict = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)


@dataclass
class InventoryReport:
    root: str
    assets: list[Asset] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    files_scanned: int = 0

    def to_dict(self) -> dict:
        components = []
        for a in self.assets:
            props = [{"name": k, "value": v} for k, v in a.properties.items()]
            components.append(
                {
                    "type": "crypto-asset",
                    "name": a.name,
                    "bom-ref": a.path,
                    "crypto_properties": props,
                }
            )
        return {
            "bomFormat": "CBOM",
            "specVersion": "1.0",
            "metadata": {
                "component": {"name": "pqaudit-inventory", "type": "application"},
                "properties": [
                    {"name": "source-root", "value": self.root},
                    {"name": "files-scanned", "value": self.files_scanned},
                ],
            },
            "components": components,
            "findings": self.findings,
            "errors": self.errors,
        }


def _finding(rule, severity, message, path=""):
    d = {"rule": rule, "severity": severity, "message": message}
    if path:
        d["path"] = path
    return d


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            yield Path(dirpath) / fn


def _looks_like_pem_cert(data: bytes) -> bool:
    return b"BEGIN CERTIFICATE" in data


def _looks_like_private_key(data: bytes) -> bool:
    return b"PRIVATE KEY" in data


def _cert_asset(path: Path, data: bytes) -> Asset | None:
    try:
        if b"BEGIN" in data:
            cert = x509.load_pem_x509_certificate(data)
        else:
            cert = x509.load_der_x509_certificate(data)
    except Exception:
        return None
    info = certmod.inspect_cert(cert)
    fp = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    props = {
        "asset_type": "certificate",
        "subject": info.subject,
        "issuer": info.issuer,
        "fingerprint-sha256": fp,
        "algorithm": info.key_algorithm,
        "key-size": str(info.key_size),
        "signature-algorithm": info.sig_algorithm,
        "not-before": info.not_before.isoformat() if info.not_before else "",
        "not-after": info.not_after.isoformat() if info.not_after else "",
        "self-signed": str(info.self_signed).lower(),
        "is-ca": str(info.is_ca).lower(),
        "pq-status": _pq_status(info.key_algorithm),
    }
    findings = [
        {"rule": f.rule, "severity": f.severity, "message": f.message}
        for f in info.findings
    ]
    return Asset(str(path), "certificate", info.subject or path.name,
                 props, findings)


def _pq_status(key_algorithm: str) -> str:
    a = key_algorithm.lower()
    if "ml-kem" in a or "ml-dsa" in a or "slh" in a or "sphincs" in a:
        return "post-quantum"
    if "rsa" in a or "ec-" in a or "ed25519" in a or "dsa" in a:
        return "classical (HNDL-exposed)"
    return "unknown"


def _read_str(buf: bytes, off: int) -> tuple[bytes, int]:
    if off + 4 > len(buf):
        raise ValueError("truncated")
    (n,) = int.from_bytes(buf[off:off + 4], "big"),
    off += 4
    return buf[off:off + n], off + n


def _openssh_key_asset(path: Path, data: bytes) -> Asset | None:
    """Parse an openssh-key-v1 private key blob.

    The public half sits unencrypted ahead of the cipher-protected
    private section, so algorithm and encryption state are always
    recoverable.
    """
    import base64

    m = re.search(
        rb"-----BEGIN OPENSSH PRIVATE KEY-----\s*(.*?)"
        rb"-----END OPENSSH PRIVATE KEY-----",
        data, re.DOTALL,
    )
    if not m:
        return None
    try:
        blob = base64.b64decode(re.sub(rb"\s+", b"", m.group(1)))
    except Exception:
        return None
    try:
        off = len(b"openssh-key-v1\x00")
        cipher, off = _read_str(blob, off)
        _kdf, off = _read_str(blob, off)
        _kdfopts, off = _read_str(blob, off)
        (nkeys,) = int.from_bytes(blob[off:off + 4], "big"),
        off += 4
        pub, off = _read_str(blob, off)
        alg_raw, _ = _read_str(pub, 0)
        alg = alg_raw.decode(errors="replace")
    except (ValueError, IndexError):
        return None
    algo = {
        "ssh-ed25519": "Ed25519",
        "ssh-rsa": "RSA",
        "ecdsa-sha2-nistp256": "EC-prime256v1",
        "ecdsa-sha2-nistp384": "EC-secp384r1",
        "ecdsa-sha2-nistp521": "EC-secp521r1",
        "sk-ssh-ed25519@openssh.com": "Ed25519 (security key)",
        "sk-ecdsa-sha2-nistp256@openssh.com": "EC-P256 (security key)",
    }.get(alg, alg)
    return Asset(
        str(path), "private-key", path.name,
        {"asset_type": "private-key", "algorithm": algo,
         "key-size": "", "format": "openssh",
         "encrypted": "false" if cipher == b"none" else "true",
         "pq-status": _pq_status(algo)},
        [],
    )


def _key_asset(path: Path, data: bytes) -> Asset | None:
    if b"OPENSSH PRIVATE KEY" in data:
        return _openssh_key_asset(path, data)
    try:
        if b"BEGIN" in data:
            obj = serialization.load_pem_private_key(data, password=None)
        else:
            obj = serialization.load_der_private_key(data, password=None)
    except TypeError:
        # Encrypted key: password required.
        return Asset(
            str(path), "private-key", path.name,
            {"asset_type": "private-key", "encrypted": "true",
             "pq-status": "unknown"},
            [_finding("CBOM-ENCRYPTED-KEY", "info",
                      "private key is passphrase-encrypted", str(path))],
        )
    except Exception:
        return None
    name = type(obj).__name__
    if name == "RSAPrivateKey":
        algo = "RSA"
    elif name == "EllipticCurvePrivateKey":
        algo = f"EC-{obj.curve.name}"
    elif name == "Ed25519PrivateKey":
        algo = "Ed25519"
    elif name == "Ed448PrivateKey":
        algo = "Ed448"
    elif name == "DSAPrivateKey":
        algo = "DSA"
    elif name == "DHPrivateKey":
        algo = "DH"
    else:
        algo = name
    size = getattr(obj, "key_size", 0) or 0
    return Asset(
        str(path), "private-key", path.name,
        {"asset_type": "private-key", "algorithm": algo,
         "key-size": str(size), "encrypted": "false",
         "pq-status": _pq_status(algo)},
        [],
    )


def _canon_proto(token: str) -> str:
    """Normalize TLS/SSL version spellings to TLSv1.2 / SSLv3 style."""
    t = token.lower()
    m = re.search(r"(ssl|tls|dtls)v?(\d)(?:[._]?(\d))?", t)
    if not m:
        return token.upper()
    fam, major, minor = m.group(1).upper(), m.group(2), m.group(3)
    prefix = {"SSL": "SSLv", "TLS": "TLSv", "DTLS": "DTLSv"}[fam]
    return prefix + major + ("." + minor if minor else "")


def _text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_TEXT_BYTES:
            return None
        return path.read_text(errors="replace")
    except OSError:
        return None


def _config_asset(path: Path) -> Asset:
    text = _text(path) or ""
    props: dict[str, object] = {"asset_type": "config"}
    findings: list[dict] = []

    protos = set()
    for m in _PROTOCOL_DIRECTIVE_RE.finditer(text):
        protos.update(t.strip() for t in re.split(r"[\s,]+", m.group(1)) if t)
    for m in re.finditer(r"(?im)^\s*ssl_protocols\s+([^;\n]+)", text):
        protos.update(t.strip() for t in re.split(r"[\s,]+", m.group(1)) if t)
    proto_list = sorted(protos)
    if proto_list:
        props["protocols"] = ",".join(proto_list)
    deprecated = sorted(
        {_canon_proto(m.group(1)) for m in _DEPRECATED_PROTO_RE.finditer(text)}
    )
    if deprecated:
        props["deprecated-protocols"] = ",".join(deprecated)
        findings.append(_finding(
            "CBOM-DEPRECATED-PROTOCOL", "high",
            f"config enables deprecated protocol(s): {', '.join(deprecated)}",
            str(path)))

    ciphers = []
    for m in _CIPHER_RE.finditer(text):
        ciphers.extend(t.strip() for t in re.split(r"[\s:,+]+", m.group(1)) if t)
    ciphers = sorted(set(ciphers))
    if ciphers:
        props["cipher-suites"] = ",".join(ciphers[:64])
    weak = sorted({c for c in ciphers if _WEAK_CIPHER_RE.search(c)})
    if weak:
        findings.append(_finding(
            "CBOM-WEAK-CIPHER", "medium",
            f"config lists weak cipher(s): {', '.join(weak[:8])}", str(path)))

    groups = []
    for m in _GROUP_RE.finditer(text):
        groups.extend(t.strip() for t in re.split(r"[\s,]+", m.group(1)) if t)
    groups = sorted(set(groups))
    if groups:
        props["named-groups"] = ",".join(groups[:32])
        pq = [g for g in groups if "MLKEM" in g.upper() or "ML-KEM" in g.upper()]
        if pq:
            props["pq-material"] = "named-group:" + ",".join(pq)
            findings.append(_finding(
                "CBOM-PQ-GROUP", "info",
                f"config offers PQ hybrid group(s): {', '.join(pq)}", str(path)))

    refs = []
    for m in _CERTFILE_RE.finditer(text):
        val = m.group(1).strip().strip("'\"")
        if val and not val.startswith(("$", "http")):
            refs.append(val)
    if refs:
        props["crypto-file-refs"] = ",".join(sorted(set(refs))[:16])

    return Asset(str(path), "config", path.name, props, findings)


def _version_tuple(v: str) -> tuple[int, ...]:
    parts = []
    for p in re.split(r"[.\-]", v):
        m = re.match(r"\d+", p)
        parts.append(int(m.group()) if m else 0)
    return tuple(parts)


def _binary_asset(path: Path) -> Asset:
    props: dict[str, object] = {"asset_type": "binary"}
    findings: list[dict] = []
    try:
        size = path.stat().st_size
        if size > MAX_BINARY_BYTES:
            props["skipped"] = f"exceeds {MAX_BINARY_BYTES} byte cap"
            return Asset(str(path), "binary", path.name, props, findings)
        data = path.read_bytes()
    except OSError as exc:
        return Asset(str(path), "binary", path.name,
                     {**props, "error": str(exc)[:120]}, findings)

    libs = []
    for rx, name in _LIB_FINGERPRINTS:
        m = rx.search(data)
        if not m:
            continue
        ver = m.group(1).decode() if m.groups() else ""
        libs.append(f"{name} {ver}".strip())
        if name == "OpenSSL" and ver:
            vt = _version_tuple(ver)
            if vt < (1, 1, 1):
                findings.append(_finding(
                    "CBOM-OLD-CRYPTO-LIB", "high",
                    f"OpenSSL {ver} is end-of-life", str(path)))
            elif vt < (3, 0, 0):
                findings.append(_finding(
                    "CBOM-OLD-CRYPTO-LIB", "medium",
                    f"OpenSSL {ver} predates the 3.x line", str(path)))
    if libs:
        props["crypto-libraries"] = ",".join(sorted(set(libs)))

    pq = []
    for rx, label in _PQ_MARKERS:
        if rx.search(data):
            pq.append(label)
    if pq:
        props["pq-material"] = ",".join(sorted(set(pq)))
        findings.append(_finding(
            "CBOM-PQ-MATERIAL", "info",
            f"binary contains PQ algorithm markers: {', '.join(sorted(set(pq)))}",
            str(path)))
    return Asset(str(path), "binary", path.name, props, findings)


def _classify(path: Path) -> str | None:
    ext = path.suffix.lower()
    name = path.name.lower()
    if (
        ext in BINARY_EXTS
        or re.search(r"\.so(\.|$)", name)
        or name.endswith((".dll", ".dylib", ".exe"))
    ):
        return "binary"
    if ext in CERT_EXTS or ext in KEY_EXTS:
        return "cert-or-key"
    if ext in CONFIG_EXTS or name in {
        "nginx.conf", "httpd.conf", "openssl.cnf", ".env",
        "dockerfile", "makefile",
    }:
        return "config"
    return None


def inventory(root: str | Path) -> InventoryReport:
    root_path = Path(root)
    rep = InventoryReport(root=str(root_path))
    if not root_path.is_dir():
        rep.errors.append(f"not a directory: {root_path}")
        return rep
    for path in _iter_files(root_path):
        kind = _classify(path)
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if kind is None:
            # Extensionless files: sniff for PEM markers so keys like
            # ~/.ssh/id_ed25519 are still inventoried.
            if size == 0 or size > MAX_TEXT_BYTES:
                continue
            try:
                head = path.read_bytes()[:8192]
            except OSError:
                continue
            if _looks_like_private_key(head):
                kind = "key-sniff"
            elif _looks_like_pem_cert(head):
                kind = "cert-sniff"
            else:
                continue
        rep.files_scanned += 1
        if kind in ("binary",):
            asset = _binary_asset(path)
            rep.assets.append(asset)
            rep.findings.extend(asset.findings)
            continue
        if size > MAX_TEXT_BYTES and kind == "config":
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            rep.errors.append(f"{path}: {exc}")
            continue
        asset = None
        if kind in ("cert-or-key", "key-sniff", "cert-sniff"):
            if kind == "key-sniff" or (
                _looks_like_private_key(data)
                and not _looks_like_pem_cert(data)
            ):
                asset = _key_asset(path, data)
            else:
                asset = _cert_asset(path, data)
                if asset is None and _looks_like_private_key(data):
                    asset = _key_asset(path, data)
        elif kind == "config":
            asset = _config_asset(path)
        if asset is not None:
            rep.assets.append(asset)
            rep.findings.extend(asset.findings)
    _summary_findings(rep)
    return rep


def _summary_findings(rep: InventoryReport) -> None:
    certs = [a for a in rep.assets if a.kind == "certificate"]
    keys = [a for a in rep.assets if a.kind == "private-key"]
    pq_certs = [a for a in certs if a.properties.get("pq-status") == "post-quantum"]
    pq_keys = [a for a in keys if a.properties.get("pq-status") == "post-quantum"]
    pq_configs = [a for a in rep.assets
                  if a.kind == "config" and "pq-material" in a.properties]
    pq_bins = [a for a in rep.assets
               if a.kind == "binary" and "pq-material" in a.properties]
    if not (pq_certs or pq_keys or pq_configs or pq_bins):
        rep.findings.append(_finding(
            "CBOM-NO-PQ-MATERIAL", "info",
            "no post-quantum algorithm material found in inventory"))
    else:
        rep.findings.append(_finding(
            "CBOM-PQ-MATERIAL-SUMMARY", "info",
            f"PQ material found: {len(pq_certs)} cert(s), "
            f"{len(pq_keys)} key(s), {len(pq_configs)} config(s), "
            f"{len(pq_bins)} binary(ies)"))
    if certs or keys:
        rep.findings.append(_finding(
            "CBOM-INVENTORY-SUMMARY", "info",
            f"{len(certs)} certificate(s), {len(keys)} private key(s), "
            f"{sum(1 for a in rep.assets if a.kind == 'config')} config(s), "
            f"{sum(1 for a in rep.assets if a.kind == 'binary')} binary(ies)"))


def write_cbom(rep: InventoryReport, path: str | Path) -> None:
    with open(path, "w") as fh:
        json.dump(rep.to_dict(), fh, indent=2)
