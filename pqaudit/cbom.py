"""CBOM-style cryptographic inventory of a directory tree.

Walks a root, classifies files into certificates, private keys,
configuration files, and binaries, then extracts algorithm and
protocol material into a Cryptographic Bill of Materials JSON
document plus policy findings.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12

from . import cert as certmod
from . import policy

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

MANIFEST_NAMES = {
    "requirements.txt", "pipfile", "pipfile.lock", "pyproject.toml",
    "setup.py", "setup.cfg", "package.json", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "go.mod",
    "go.sum", "cargo.toml", "cargo.lock", "gemfile", "gemfile.lock",
    "pom.xml", "build.gradle", "build.gradle.kts", "packages.config",
    "composer.json", "pubspec.yaml", "package.swift", "conanfile.txt",
    "conanfile.py", "vcpkg.json", "packages.lock.json",
    "environment.yml", "environment.yaml", "conda.yaml",
}
SSH_KEYLIST_NAMES = {
    "authorized_keys", "authorized_keys2", "known_hosts",
    "known_hosts.old", "id_rsa.pub", "id_dsa.pub", "id_ecdsa.pub",
    "id_ed25519.pub",
}
SSH_CONFIG_NAMES = {"ssh_config", "sshd_config"}

# OpenSSL cipher-string macros are directives, not algorithms.
_CIPHER_MACROS = {
    "HIGH", "MEDIUM", "LOW", "DEFAULT", "ALL", "COMPLEMENTOF",
    "SUITEB", "SUITEB128", "SUITEB192", "SECLEVEL", "FIPS",
    "COMPLEMENTOFALL", "KEEPER",
}

# SSH algorithm-list keywords mapped to inventory properties.
_SSH_ALGO_KEYS = {
    "kexalgorithms": "ssh-kex",
    "hostkeyalgorithms": "ssh-hostkey",
    "pubkeyacceptedalgorithms": "ssh-pubkey",
    "casignaturealgorithms": "ssh-casig",
    "ciphers": "ssh-ciphers",
    "macs": "ssh-macs",
}
_SSH_FILE_KEYS = {"identityfile", "certificatefile"}
_SSH_KEYWORD_RE = re.compile(
    r"(?im)^\s*(KexAlgorithms|HostKeyAlgorithms|"
    r"PubkeyAcceptedAlgorithms|CASignatureAlgorithms|Ciphers|MACs|"
    r"IdentityFile|CertificateFile)\s*(?:=|\s+)\s*(.+?)\s*$"
)
_SSH_KEYTYPE_RE = re.compile(
    r"\b((?:ssh|ecdsa|sk|rsa)-[a-z0-9-]+(?:@openssh\.com)?|"
    r"mlkem[0-9]+x[0-9]+-sha256)\b"
)

_CRYPTO_PACKAGES = [
    "cryptography", "pyopenssl", "pyjwt", "jwcrypto",
    "python-jose", "python_jose", "joserfc", "authlib",
    "pycryptodome", "pycrypto", "paramiko", "oscrypto", "pynacl",
    "pyhanko", "endesive", "node-forge", "jsonwebtoken",
    "node-jose", "jsrsasign", "node-rsa", "openpgp", "tweetnacl",
    "libsodium-wrappers", "libsodium", "pkijs", "@peculiar/webcrypto",
    "@noble/curves", "@noble/hashes", "@noble/ciphers", "elliptic",
    "jose", "golang.org/x/crypto", "cloudflare/circl", "gtank/kyber",
    "go.step.sm/crypto", "lestrrat-go/jwx", "go-jose",
    "aub.epfl.ch", "rustls", "aws-lc-rs", "aws-lc-sys", "liboqs",
    "liboqs-rs", "pqcrypto", "openssl-sys", "rust-openssl",
    "ed25519-dalek", "bouncycastle", "bcprov-jdk18on",
    "bcprov-jdk15on", "bcprov", "bcpkix", "conscrypt", "rbnacl",
    "net-ssh", "mbedtls", "wolfssl", "botan", "nettle", "gnutls",
    "openssl", "jwt", "rsa", "signature",
]
_CRYPTO_PKG_RE = re.compile(
    r"(?<![a-zA-Z0-9._@])("
    + "|".join(
        sorted((re.escape(p) for p in _CRYPTO_PACKAGES),
               key=len, reverse=True)
    )
    + r")(?![a-zA-Z0-9._@])",
    re.IGNORECASE,
)
_PQ_CAPABLE_DEPS = {
    "liboqs", "liboqs-rs", "pqcrypto", "cloudflare/circl",
    "aws-lc-rs", "aws-lc-sys", "botan", "openssl", "openssl-sys",
    "rust-openssl", "bouncycastle", "bcprov", "bcprov-jdk15on",
    "bcprov-jdk18on", "bcpkix",
}
_DEPRECATED_DEPS = {"pycrypto", "python-jose", "python_jose"}

_CAT_RANK = {
    "deprecated": 0, "flagged": 1, "unknown": 2,
    "acceptable": 3, "pqc": 4,
}
_CAT_FINDINGS = {
    "flagged": ("CBOM-NONCOMPLIANT-ALGO", "high",
                "non-compliant algorithm(s)"),
    "deprecated": ("CBOM-DEPRECATED-ALGO", "high",
                   "deprecated algorithm(s)"),
    "unknown": ("CBOM-UNKNOWN-ALGO", "info",
                "unclassified algorithm(s)"),
}

# Deprecated protocol tokens that appear in TLS configs.
_DEPRECATED_PROTO_RE = re.compile(
    r"\b(SSLv[23]|TLSv?1\.0|TLSv?1\.1|TLSv1(?!\.\d)|"
    r"TLS1[._]0|TLS1[._]1|DTLSv?1\.0)\b",
    re.IGNORECASE,
)
_DIRECTIVE_VALUE_RE = (
    r"[\"']?\s*(?:=|:|\s+)\s*"
    r"(?:[\"']([^\"'\n]+)[\"']|([^;\n]+))"
)
_PROTOCOL_DIRECTIVE_RE = re.compile(
    r"\b(?:ssl_protocols|sslprotocol|ssl_min_protocol|ssl_max_protocol|"
    r"ssl-min-proto|ssl-max-proto|min_version|max_version|"
    r"minprotocol|maxprotocol)\b" + _DIRECTIVE_VALUE_RE,
    re.IGNORECASE,
)
_CIPHER_RE = re.compile(
    r"\b(?:sslciphersuite[a-z0-9._-]*|ssl_ciphers|ciphersuites?|"
    r"cipher_string)\b" + _DIRECTIVE_VALUE_RE,
    re.IGNORECASE,
)
_GROUP_RE = re.compile(
    r"(?:\b(?:ssl_ecdh_curve|supported_groups|groups|namedgroup)\b|"
    r"(?:ssl_conf_command|sslopensslconfcmd)[^;\n]*\bgroups\b)"
    + _DIRECTIVE_VALUE_RE,
    re.IGNORECASE,
)
_CERTFILE_RE = re.compile(
    r"\b(?:sslcertificatekeyfile|sslcertificatefile|"
    r"sslcacertificatefile|ssl_certificate_key|ssl_certificate|"
    r"certfile|keyfile|certificate|private_key)\b" + _DIRECTIVE_VALUE_RE,
    re.IGNORECASE,
)

_WEAK_CIPHER_RE = re.compile(
    r"(?i)(NULL|EXPORT|RC4|DES40|MD5|anon\b|eNULL)",
)
_PROTO_TOKEN_RE = re.compile(
    r"[+-]?(?:d?tls|ssl)v?\d+(?:[._]\d+)?", re.IGNORECASE,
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


def _nx_prop(name: str, value: object) -> dict:
    return {"name": name, "value": str(value)}


def _bom_ref(prefix: str, *parts: object) -> str:
    digest = hashlib.sha256(
        "\x1f".join(str(p) for p in parts).encode()
    ).hexdigest()[:24]
    return f"{prefix}/{digest}"


def _asset_properties(asset: Asset) -> list[dict]:
    props = [
        _nx_prop("pqaudit:path", asset.path),
        _nx_prop("pqaudit:asset-kind", asset.kind),
    ]
    props.extend(
        _nx_prop(f"pqaudit:asset:{key}", value)
        for key, value in sorted(asset.properties.items())
    )
    return props


def _primitive_for(name: str) -> str:
    n = re.sub(r"[^a-z0-9]", "", name.lower())
    if any(s in n for s in ("mlkem", "kyber", "ntru", "sntrup")):
        return "kem"
    if any(s in n for s in ("mldsa", "slhdsa", "dilithium", "falcon", "sphincs")):
        return "signature"
    if any(s in n for s in ("ed25519", "ed448", "eddsa", "ecdsa", "dsa")):
        return "signature"
    if any(s in n for s in ("x25519", "x448", "ecdh", "diffiehellman", "ffdhe")):
        return "key-agree"
    if any(s in n for s in ("sha256", "sha384", "sha512", "sha3", "shake",
                            "kmac", "md5", "sha1")):
        return "hash"
    if any(s in n for s in ("hkdf", "pbkdf", "argon2", "scrypt", "bcrypt")):
        return "kdf"
    if any(s in n for s in ("chacha", "rc4", "rc2")):
        return "stream-cipher"
    if any(s in n for s in ("aes", "camellia", "aria", "des", "3des")):
        return "ae" if "gcm" in n or "ccm" in n else "block-cipher"
    return ""


def _parameter_for(name: str) -> str:
    low = name.lower()
    for pattern in (
        r"ml-?kem-?(512|768|1024)",
        r"ml-?dsa-?(44|65|87)",
        r"rsa[^0-9]*(2048|3072|4096|7680|8192)",
        r"(?:nistp|p-|secp)(224|256|384|521)",
        r"aes-?(128|192|256)",
    ):
        m = re.search(pattern, low)
        if m:
            return m.group(1)
    return ""


def _is_protocol_name(name: str) -> bool:
    return bool(re.fullmatch(r"(?:d?tls|ssl)v?\d(?:[._]\d)?", name.lower()))


def _algorithm_component(item: dict, source_paths: list[str]) -> dict:
    name = item["algorithm"]
    if _is_protocol_name(name):
        crypto = {
            "assetType": "protocol",
            "protocolProperties": {
                "type": "tls" if "tls" in name.lower() else "other",
                "version": name,
            },
        }
    else:
        alg_props = {}
        primitive = _primitive_for(name)
        parameter = _parameter_for(name)
        if primitive:
            alg_props["primitive"] = primitive
        if parameter:
            alg_props["parameterSetIdentifier"] = parameter
        crypto = {"assetType": "algorithm"}
        if alg_props:
            crypto["algorithmProperties"] = alg_props
    return {
        "type": "cryptographic-asset",
        "bom-ref": _bom_ref(
            "crypto/algorithm", name, item.get("key_size", 0),
            item["category"], item["cnsa_status"],
        ),
        "name": name,
        "cryptoProperties": crypto,
        "properties": [
            _nx_prop("pqaudit:source-paths", ",".join(source_paths[:16])),
            _nx_prop("pqaudit:advisory-category", item["category"]),
            _nx_prop("pqaudit:cnsa-status", item["cnsa_status"]),
            _nx_prop("pqaudit:classification-reason", item["reason"]),
        ],
    }


def _file_component(asset: Asset) -> dict:
    comp = {
        "type": "file",
        "bom-ref": _bom_ref("file", asset.path, asset.kind),
        "name": asset.name,
        "properties": _asset_properties(asset),
    }
    if asset.kind == "certificate":
        cert_props = {"certificateFormat": "X.509"}
        mapping = {
            "subject": "subjectName",
            "issuer": "issuerName",
            "not-before": "notValidBefore",
            "not-after": "notValidAfter",
        }
        for source, target in mapping.items():
            value = asset.properties.get(source)
            if value:
                cert_props[target] = value
        comp["type"] = "cryptographic-asset"
        comp["cryptoProperties"] = {
            "assetType": "certificate",
            "certificateProperties": cert_props,
        }
    elif asset.kind == "private-key":
        key_props = {"type": "private-key"}
        size = str(asset.properties.get("key-size", ""))
        if size.isdigit() and int(size):
            key_props["size"] = int(size)
        if asset.properties.get("format"):
            key_props["format"] = asset.properties["format"]
        comp["type"] = "cryptographic-asset"
        comp["cryptoProperties"] = {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": key_props,
        }
    return comp


@dataclass
class InventoryReport:
    root: str
    assets: list[Asset] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    files_scanned: int = 0
    compliance_items: list[dict] = field(default_factory=list)
    compliance: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        components = [_file_component(a) for a in self.assets]
        by_algorithm: dict[tuple, dict] = {}
        sources: dict[tuple, list[str]] = {}
        for item in self.compliance_items:
            # RSA-2048 and RSA-3072 share a display name but carry
            # different verdicts. Key components by parameter set and
            # verdict so downstream consumers do not see only one.
            key = (
                item["algorithm"].lower(),
                item.get("key_size", 0),
                item["category"],
                item["cnsa_status"],
            )
            by_algorithm.setdefault(key, item)
            sources.setdefault(key, [])
            if item["path"] not in sources[key]:
                sources[key].append(item["path"])
        for key in sorted(by_algorithm, key=str):
            components.append(
                _algorithm_component(by_algorithm[key], sources[key])
            )
        # A bundle file holding two certificates yields two assets with
        # the same path-derived bom-ref. CycloneDX bom-refs must be
        # unique, so suffix repeats.
        seen_refs: dict[str, int] = {}
        for comp in components:
            ref = comp["bom-ref"]
            seen_refs[ref] = seen_refs.get(ref, 0) + 1
            if seen_refs[ref] > 1:
                comp["bom-ref"] = f"{ref}/{seen_refs[ref]}"

        properties = [
            _nx_prop("pqaudit:source-root", self.root),
            _nx_prop("pqaudit:files-scanned", self.files_scanned),
        ]
        for category, count in sorted(self.compliance.items()):
            properties.append(
                _nx_prop(f"pqaudit:compliance:{category}", count)
            )
        properties.extend(
            _nx_prop("pqaudit:compliance-item", json.dumps(item, sort_keys=True))
            for item in self.compliance_items
        )
        properties.extend(
            _nx_prop(
                f"pqaudit:finding:{finding['rule']}",
                json.dumps(finding, sort_keys=True),
            )
            for finding in self.findings
        )
        properties.extend(
            _nx_prop("pqaudit:error", error) for error in self.errors
        )
        timestamp = dt.datetime.now(dt.timezone.utc).isoformat().replace(
            "+00:00", "Z"
        )
        return {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "component": {
                    "name": "pqaudit-inventory",
                    "type": "application",
                },
            },
            "components": components,
            "properties": properties,
        }


def _finding(rule, severity, message, path=""):
    d = {"rule": rule, "severity": severity, "message": message}
    if path:
        d["path"] = path
    return d


def _flush_policy(path, judged, items, findings, skip=frozenset(),
                  suppress_categories=frozenset()):
    """Record algorithm verdicts and emit grouped policy findings.

    ``judged`` is a list of ``(algorithm, key_size, Verdict)`` tuples.
    Every judged algorithm lands in ``items`` for the report rollup.
    Findings group by category, one per asset per category, and skip
    algorithms already covered by a more specific finding (``skip``)
    or whole categories suppressed by the caller.
    """
    by_cat: dict[str, list[str]] = {}
    for algo, size, verdict in judged:
        items.append({
            "path": str(path),
            "algorithm": algo,
            "key_size": size,
            "category": verdict.category,
            "reason": verdict.reason,
            "cnsa_status": verdict.cnsa_status,
        })
        if (
            verdict.category in _CAT_FINDINGS
            and verdict.category not in suppress_categories
            and algo not in skip
            and _canon_proto(algo) not in skip
        ):
            by_cat.setdefault(verdict.category, []).append(algo)
    for cat, (rule, sev, label) in _CAT_FINDINGS.items():
        if cat not in by_cat:
            continue
        algos = sorted(set(by_cat[cat]))
        shown = ", ".join(algos[:8])
        if len(algos) > 8:
            shown += f" +{len(algos) - 8} more"
        findings.append(_finding(rule, sev, f"{label}: {shown}", str(path)))


def _compliance_props(judged) -> dict:
    """Worst-category compliance property pair for an asset."""
    if not judged:
        return {}
    worst = min(judged, key=lambda j: _CAT_RANK[j[2].category])
    return {
        "compliance": worst[2].category,
        "compliance-detail": worst[2].reason,
        "cnsa-status": worst[2].cnsa_status,
    }


def _iter_files(root: Path, errors: list | None = None):
    for dirpath, dirnames, filenames in os.walk(root):
        kept = []
        for d in dirnames:
            if d in SKIP_DIRS:
                continue
            # os.walk does not descend into symlinked directories.
            # Record each one so skipped trees stay visible instead
            # of silently missing from the inventory.
            if errors is not None and (Path(dirpath) / d).is_symlink():
                errors.append(
                    f"{Path(dirpath) / d}: symlinked directory "
                    "not followed")
            kept.append(d)
        dirnames[:] = kept
        for fn in filenames:
            p = Path(dirpath) / fn
            # Regular files only. A FIFO or device node with a
            # crypto-looking suffix would block the walk forever on
            # read, and a broken symlink stats as nothing.
            if p.is_file():
                yield p


def _looks_like_pem_cert(data: bytes) -> bool:
    return b"BEGIN CERTIFICATE" in data


def _looks_like_private_key(data: bytes) -> bool:
    return b"PRIVATE KEY" in data


def _certificate_asset(path: Path, cert: x509.Certificate, items: list) -> Asset:
    info = certmod.inspect_cert(cert)
    fp = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    props = {
        "asset_type": "certificate",
        "subject": info.subject,
        "issuer": info.issuer,
        "fingerprint-sha256": fp,
        "public-key-fingerprint-sha256": info.public_key_sha256,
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
    judged = []
    if info.key_algorithm:
        v = policy.classify(info.key_algorithm, info.key_size)
        judged.append((info.key_algorithm, info.key_size, v))
    # cert.py already reports weak keys and deprecated curves; do not
    # double-report the same algorithm through the policy layer.
    covered = {f["rule"] for f in findings} & {
        "CERT-WEAK-KEY", "CERT-DEPRECATED-CURVE",
    }
    suppress = {"flagged", "deprecated"} if covered else frozenset()
    _flush_policy(path, judged, items, findings,
                  suppress_categories=suppress)
    props.update(_compliance_props(judged))
    return Asset(str(path), "certificate", info.subject or path.name,
                 props, findings)


def _cert_assets(path: Path, data: bytes, items: list,
                 errors: list | None = None) -> list[Asset]:
    # Salvage per block: one corrupt PEM block must not discard the
    # valid certificates around it. (pki.load_pem_certs stays strict
    # for chain validation, where a dropped block matters.)
    certs: list[x509.Certificate] = []
    if b"BEGIN CERTIFICATE" in data:
        rest = data
        while True:
            start = rest.find(b"-----BEGIN CERTIFICATE-----")
            if start == -1:
                break
            end = rest.find(b"-----END CERTIFICATE-----", start)
            if end == -1:
                if errors is not None:
                    errors.append(
                        f"{path}: unterminated PEM certificate block")
                break
            end += len(b"-----END CERTIFICATE-----")
            try:
                certs.append(x509.load_pem_x509_certificate(rest[start:end]))
            except ValueError:
                if errors is not None:
                    errors.append(
                        f"{path}: unparseable PEM certificate block skipped")
            rest = rest[end:]
    else:
        try:
            certs.append(x509.load_der_x509_certificate(data))
        except ValueError:
            return []
    return [_certificate_asset(path, cert, items) for cert in certs]


def _pq_status(key_algorithm: str) -> str:
    a = key_algorithm.lower()
    n = re.sub(r"[^a-z0-9]", "", a)
    # Compact type names (MLKEM768PrivateKey, mlkem768x25519-sha256)
    # carry no hyphens, so match PQ material on the normalized name.
    if any(s in n for s in ("mlkem", "mldsa", "slhdsa", "sphincs", "kyber")):
        return "post-quantum"
    if "rsa" in a or "ec-" in a or "ed25519" in a or "ed448" in a \
            or "dsa" in a or "x25519" in a or "x448" in a:
        return "classical (HNDL-exposed)"
    return "unknown"


def _read_str(buf: bytes, off: int) -> tuple[bytes, int]:
    if off < 0 or off + 4 > len(buf):
        raise ValueError("truncated")
    (n,) = int.from_bytes(buf[off:off + 4], "big"),
    off += 4
    if off + n > len(buf):
        raise ValueError("truncated")
    return buf[off:off + n], off + n


def _openssh_key_asset(path: Path, data: bytes,
                       items: list) -> Asset | None:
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
        magic = b"openssh-key-v1\x00"
        if not blob.startswith(magic):
            raise ValueError("bad magic")
        off = len(magic)
        cipher, off = _read_str(blob, off)
        _kdf, off = _read_str(blob, off)
        _kdfopts, off = _read_str(blob, off)
        if off + 4 > len(blob):
            raise ValueError("truncated")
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
    judged = [(algo, 0, policy.classify(algo))]
    findings: list[dict] = []
    _flush_policy(path, judged, items, findings)
    props = {
        "asset_type": "private-key", "algorithm": algo,
        "key-size": "", "format": "openssh",
        "encrypted": "false" if cipher == b"none" else "true",
        "pq-status": _pq_status(algo),
    }
    props.update(_compliance_props(judged))
    return Asset(str(path), "private-key", path.name, props, findings)


def _key_asset(path: Path, data: bytes, items: list) -> Asset | None:
    if b"OPENSSH PRIVATE KEY" in data:
        return _openssh_key_asset(path, data, items)
    try:
        if b"BEGIN" in data:
            obj = serialization.load_pem_private_key(data, password=None)
        else:
            obj = serialization.load_der_private_key(data, password=None)
    except TypeError:
        # Encrypted key: password required.
        findings = [
            _finding("CBOM-ENCRYPTED-KEY", "info",
                     "private key is passphrase-encrypted", str(path))]
        judged = [("(encrypted)", 0, policy.Verdict("unknown", "passphrase-encrypted key"))]
        items.append({
            "path": str(path), "algorithm": "(encrypted)",
            "key_size": 0,
            "category": "unknown",
            "reason": "passphrase-encrypted key",
            "cnsa_status": "unknown",
        })
        props = {"asset_type": "private-key", "encrypted": "true",
                 "pq-status": "unknown", "compliance": "unknown"}
        return Asset(str(path), "private-key", path.name, props, findings)
    except Exception:
        return None
    return _key_object_asset(path, obj, items)


def _key_object_asset(path: Path, obj, items: list,
                      fmt: str = "") -> Asset:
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
    judged = [(algo, size, policy.classify(algo, size))]
    findings: list[dict] = []
    _flush_policy(path, judged, items, findings)
    props = {
        "asset_type": "private-key", "algorithm": algo,
        "key-size": str(size), "encrypted": "false",
        "pq-status": _pq_status(algo),
    }
    if fmt:
        props["format"] = fmt
    props.update(_compliance_props(judged))
    return Asset(str(path), "private-key", path.name, props, findings)


def _pkcs12_unreadable_asset(path: Path, items: list) -> Asset:
    findings = [
        _finding(
            "CBOM-PKCS12-UNREADABLE", "info",
            "PKCS12 container is encrypted or malformed; "
            "passwordless parse failed", str(path))
    ]
    items.append({
        "path": str(path), "algorithm": "(pkcs12)",
        "key_size": 0, "category": "unknown",
        "reason": "passwordless PKCS12 parse failed",
        "cnsa_status": "unknown",
    })
    props = {
        "asset_type": "private-key", "encrypted": "unknown",
        "format": "pkcs12", "pq-status": "unknown",
        "compliance": "unknown",
    }
    return Asset(str(path), "private-key", path.name, props, findings)


def _pkcs12_assets(path: Path, data: bytes, items: list) -> list[Asset]:
    try:
        key, leaf, cas = pkcs12.load_key_and_certificates(data, None)
    except Exception:
        return [_pkcs12_unreadable_asset(path, items)]
    assets: list[Asset] = []
    if key is not None:
        assets.append(_key_object_asset(path, key, items, fmt="pkcs12"))
    seen: set[bytes] = set()
    for cert in [leaf, *(cas or [])]:
        if cert is None:
            continue
        der = cert.public_bytes(Encoding.DER)
        if der in seen:
            continue
        seen.add(der)
        assets.append(_certificate_asset(path, cert, items))
    return assets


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


def _directive_value(match) -> str:
    value = match.group(1) if match.group(1) is not None else match.group(2)
    return value or ""


def _config_tokens(value: str) -> list[str]:
    """Split a loosely structured config directive into clean tokens."""
    value = value.split("#", 1)[0].strip().rstrip(",")
    if value.startswith("["):
        end = value.find("]")
        value = value[1:end] if end != -1 else value[1:]
    tokens = []
    for part in re.split(r"[\s,]+", value):
        token = part.strip().strip(";").strip("[]{}").strip("'\"")
        if token:
            tokens.append(token)
    return tokens


def _directive_tokens(rx, text: str) -> list[str]:
    tokens = []
    for line in text.splitlines():
        if line.lstrip().startswith(("#", ";", "//")):
            continue
        for match in rx.finditer(line):
            tokens.extend(_config_tokens(_directive_value(match)))
    return tokens


def _config_asset(path: Path, items: list,
                  text: str | None = None) -> Asset | None:
    if text is None:
        text = _text(path) or ""
    props: dict[str, object] = {"asset_type": "config"}
    findings: list[dict] = []
    judged: list[tuple[str, int, policy.Verdict]] = []

    # Protocol directives capture to end-of-line, which on lines with
    # trailing options (HAProxy bind params) sweeps in unrelated
    # tokens. Keep only version-shaped tokens and Apache set
    # selectors ("all"/"none", optionally signed).
    proto_tokens = _directive_tokens(_PROTOCOL_DIRECTIVE_RE, text)
    protos = {
        t for t in proto_tokens
        if _PROTO_TOKEN_RE.fullmatch(t)
        or t.lstrip("+-").lower() in {"all", "none"}
    }
    proto_list = sorted(protos)
    enabled_protos: list[str] = []
    disabled_protos: list[str] = []
    for proto in proto_list:
        if proto.lstrip("+-").lower() in {"all", "none"}:
            continue
        if proto.startswith("-"):
            disabled_protos.append(_canon_proto(proto[1:]))
            continue
        enabled = proto[1:] if proto.startswith("+") else proto
        enabled_protos.append(enabled)
    if proto_list:
        props["protocols"] = ",".join(proto_list)
    if disabled_protos:
        props["disabled-protocols"] = ",".join(sorted(set(disabled_protos)))
    for proto in sorted(set(enabled_protos)):
        judged.append((proto, 0, policy.classify(proto)))
    deprecated = sorted({
        _canon_proto(proto)
        for proto in enabled_protos
        if policy.classify(proto).category == "deprecated"
    })
    if deprecated:
        props["deprecated-protocols"] = ",".join(deprecated)
        findings.append(_finding(
            "CBOM-DEPRECATED-PROTOCOL", "high",
            f"config enables deprecated protocol(s): {', '.join(deprecated)}",
            str(path)))

    ciphers = []
    for token in _directive_tokens(_CIPHER_RE, text):
        token = re.sub(r"@seclevel=\d+$", "", token, flags=re.IGNORECASE)
        ciphers.extend(t for t in re.split(r"[:+]+", token) if t)
    ciphers = sorted(set(ciphers))
    if ciphers:
        props["cipher-suites"] = ",".join(ciphers[:64])
        for c in ciphers:
            # OpenSSL cipher-string operators: "!"/"-" remove a cipher
            # from the set instead of enabling it, and "@SECLEVEL=n"
            # is a directive. Neither is an enabled algorithm.
            if (
                c.upper() not in _CIPHER_MACROS
                and not c.startswith(("!", "-"))
                and not c.upper().startswith("@SECLEVEL")
            ):
                judged.append((c, 0, policy.classify(c)))
    weak = sorted({
        c for c in ciphers
        if not c.startswith(("!", "-")) and _WEAK_CIPHER_RE.search(c)
    })
    if weak:
        findings.append(_finding(
            "CBOM-WEAK-CIPHER", "medium",
            f"config lists weak cipher(s): {', '.join(weak[:8])}", str(path)))

    groups = []
    for token in _directive_tokens(_GROUP_RE, text):
        groups.extend(t for t in token.split(":") if t)
    groups = sorted(set(groups))
    if groups:
        props["named-groups"] = ",".join(groups[:32])
        for g in groups:
            judged.append((g, 0, policy.classify(g)))
        pq = [g for g in groups if "MLKEM" in g.upper() or "ML-KEM" in g.upper()]
        if pq:
            props["pq-material"] = "named-group:" + ",".join(pq)
            findings.append(_finding(
                "CBOM-PQ-GROUP", "info",
                f"config offers PQ hybrid group(s): {', '.join(pq)}", str(path)))

    refs = []
    for val in _directive_tokens(_CERTFILE_RE, text):
        if val and not val.startswith(("$", "http")):
            refs.append(val)
    if refs:
        props["crypto-file-refs"] = ",".join(sorted(set(refs))[:16])

    if not (proto_list or deprecated or ciphers or groups or refs):
        return None

    # Deprecated protocols and weak ciphers already have dedicated
    # findings; skip re-reporting those exact strings through policy.
    skip = set(deprecated) | set(weak)
    _flush_policy(path, judged, items, findings, skip=skip)
    props.update(_compliance_props(judged))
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


def _looks_like_ssh_config(text: str) -> bool:
    return bool(_SSH_KEYWORD_RE.search(text))


def _has_config_directives(text: str) -> bool:
    return any(
        rx.search(text)
        for rx in (_PROTOCOL_DIRECTIVE_RE, _CIPHER_RE, _GROUP_RE,
                   _CERTFILE_RE)
    )


def _ssh_config_asset(path: Path, items: list,
                      text: str) -> Asset:
    props: dict[str, object] = {"asset_type": "config", "ssh-config": "true"}
    findings: list[dict] = []
    judged: list[tuple[str, int, policy.Verdict]] = []
    seen_props: dict[str, list[str]] = {}
    refs: list[str] = []
    for m in _SSH_KEYWORD_RE.finditer(text):
        key = m.group(1).lower()
        value = m.group(2).strip().strip("'\"")
        # Drop trailing comments on the same line.
        value = value.split("#", 1)[0].strip().rstrip(",")
        if not value:
            continue
        if key in _SSH_ALGO_KEYS:
            algos = [a.strip() for a in value.split(",") if a.strip()]
            prop = _SSH_ALGO_KEYS[key]
            seen_props.setdefault(prop, [])
            for a in algos:
                if a not in seen_props[prop]:
                    seen_props[prop].append(a)
                judged.append((a, 0, policy.classify(a)))
        elif key in _SSH_FILE_KEYS:
            refs.append(value)
    for prop, algos in seen_props.items():
        props[prop] = ",".join(sorted(set(algos))[:32])
    if refs:
        props["crypto-file-refs"] = ",".join(sorted(set(refs))[:16])
    _flush_policy(path, judged, items, findings)
    props.update(_compliance_props(judged))
    return Asset(str(path), "config", path.name, props, findings)


def _ssh_keylist_asset(path: Path, items: list,
                       text: str) -> Asset | None:
    algos = []
    for m in _SSH_KEYTYPE_RE.finditer(text):
        a = m.group(1)
        if a not in algos:
            algos.append(a)
    if not algos:
        return None
    judged = [(a, 0, policy.classify(a)) for a in algos]
    findings: list[dict] = []
    _flush_policy(path, judged, items, findings)
    props = {
        "asset_type": "ssh-key-list",
        "key-algorithms": ",".join(algos[:32]),
        "key-type-count": str(len(algos)),
    }
    props.update(_compliance_props(judged))
    return Asset(str(path), "ssh-keys", path.name, props, findings)


def _manifest_asset(path: Path, text: str) -> Asset | None:
    pkgs = []
    for m in _CRYPTO_PKG_RE.finditer(text):
        p = m.group(1)
        if p.lower() not in {q.lower() for q in pkgs}:
            pkgs.append(p)
    if not pkgs:
        return None
    findings: list[dict] = []
    pq = sorted({p for p in pkgs if p.lower() in _PQ_CAPABLE_DEPS})
    dep = sorted({p for p in pkgs if p.lower() in _DEPRECATED_DEPS})
    props: dict[str, object] = {
        "asset_type": "dependency-manifest",
        "crypto-packages": ",".join(sorted(pkgs)[:48]),
        "crypto-package-count": str(len(pkgs)),
    }
    if pq:
        props["pq-capable-packages"] = ",".join(pq[:24])
        findings.append(_finding(
            "CBOM-PQ-CAPABLE-DEP", "info",
            f"dependencies with PQ algorithm support: {', '.join(pq[:8])}",
            str(path)))
    if dep:
        findings.append(_finding(
            "CBOM-DEPRECATED-DEP", "low",
            f"unmaintained crypto dependencies: {', '.join(dep[:8])}",
            str(path)))
    return Asset(str(path), "manifest", path.name, props, findings)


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
    if name in MANIFEST_NAMES or (
        name.startswith("requirements") and ext == ".txt"
    ):
        return "manifest"
    if name in SSH_CONFIG_NAMES:
        return "ssh-config"
    if (
        name in SSH_KEYLIST_NAMES
        or name.startswith("known_hosts")
        or ext == ".pub"
    ):
        return "ssh-keylist"
    if name == "config":
        return "maybe-config"
    if ext in CONFIG_EXTS or name in {
        "nginx.conf", "httpd.conf", "openssl.cnf", ".env",
        "dockerfile", "makefile",
    }:
        return "config"
    return None


def inventory(root: str | Path) -> InventoryReport:
    root_path = Path(root)
    rep = InventoryReport(root=str(root_path))
    items: list[dict] = []
    if not root_path.is_dir():
        rep.errors.append(f"not a directory: {root_path}")
        return rep
    text_kinds = {"config", "maybe-config", "ssh-config",
                  "ssh-keylist", "manifest"}
    for path in _iter_files(root_path, rep.errors):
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
        if kind in text_kinds and size > MAX_TEXT_BYTES:
            continue
        if kind == "cert-or-key" and size > MAX_BINARY_BYTES:
            rep.errors.append(
                f"{path}: exceeds {MAX_BINARY_BYTES} byte cap; skipped")
            continue
        rep.files_scanned += 1
        if kind == "binary":
            asset = _binary_asset(path)
            rep.assets.append(asset)
            rep.findings.extend(asset.findings)
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            rep.errors.append(f"{path}: {exc}")
            continue
        assets: list[Asset] = []
        asset = None
        if kind in ("cert-or-key", "key-sniff", "cert-sniff"):
            if path.suffix.lower() in {".p12", ".pfx"}:
                assets.extend(_pkcs12_assets(path, data, items))
            else:
                assets.extend(_cert_assets(path, data, items, rep.errors))
                if _looks_like_private_key(data):
                    key_asset = _key_asset(path, data, items)
                    if key_asset is not None:
                        assets.append(key_asset)
            if not assets:
                rep.errors.append(
                    f"{path}: no parseable certificate or private key "
                    "material")
        elif kind in ("config", "ssh-config", "ssh-keylist", "manifest",
                      "maybe-config"):
            text = data.decode("utf-8", errors="replace")
            if kind == "config":
                asset = _config_asset(path, items, text)
            elif kind == "ssh-config":
                asset = _ssh_config_asset(path, items, text)
            elif kind == "ssh-keylist":
                asset = _ssh_keylist_asset(path, items, text)
            elif kind == "manifest":
                asset = _manifest_asset(path, text)
            else:  # maybe-config: generic "config" filename
                if _looks_like_ssh_config(text):
                    asset = _ssh_config_asset(path, items, text)
                elif _has_config_directives(text):
                    asset = _config_asset(path, items, text)
            if asset is not None:
                assets.append(asset)
        for asset in assets:
            rep.assets.append(asset)
            rep.findings.extend(asset.findings)
    rep.compliance_items = items
    _summary_findings(rep)
    return rep


def _summary_findings(rep: InventoryReport) -> None:
    counts = {c: 0 for c in policy.CATEGORIES}
    for it in rep.compliance_items:
        counts[it["category"]] = counts.get(it["category"], 0) + 1
    rep.compliance = {
        **counts,
        "algorithm-references": len(rep.compliance_items),
    }
    rep.findings.append(_finding(
        "CBOM-COMPLIANCE-SUMMARY", "info",
        "compliance: "
        f"{counts['pqc']} pqc, {counts['acceptable']} acceptable, "
        f"{counts['flagged']} flagged, {counts['deprecated']} "
        f"deprecated, {counts['unknown']} unknown algorithm "
        f"reference(s) across {len(rep.assets)} asset(s)"))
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
            f"{sum(1 for a in rep.assets if a.kind == 'binary')} binary(ies), "
            f"{sum(1 for a in rep.assets if a.kind == 'ssh-keys')} "
            f"ssh key list(s), "
            f"{sum(1 for a in rep.assets if a.kind == 'manifest')} "
            f"manifest(s)"))


def write_cbom(rep: InventoryReport, path: str | Path) -> None:
    with open(path, "w") as fh:
        json.dump(rep.to_dict(), fh, indent=2)
