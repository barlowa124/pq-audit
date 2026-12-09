"""Cryptographic algorithm policy classification.

Maps algorithm and cipher-suite names onto the transition categories
used by the NSA PP-26-4956 / CNSA framework:

- ``pqc``: CNSA 2.0 algorithms (ML-KEM, ML-DSA, SLH-DSA, HashML-DSA,
  stateful hash-based signatures, pre-standard Kyber/Dilithium names,
  and hybrid key-exchange groups).
- ``acceptable``: quantum-adequate primitives that are not on the NSA
  non-compliance list. Covers CNSA 1.0 transitional algorithms
  (RSA >= 3072, DH >= 3072, P-384/P-521) and modern symmetric or hash
  primitives.
- ``flagged``: on the NSA PP-26-4956 non-compliance list. Covers
  P-256 and other non-CNSA curves, X25519/Curve25519, EdDSA, DSA,
  RSA < 3072, DH < 3072, and pairing-based cryptography.
- ``deprecated``: broken or dead independent of the quantum
  transition. Covers SHA-1, MD5, RC4, DES, EXPORT/NULL/anon suites,
  SSLv3 and TLS 1.0/1.1, and sub-2048-bit RSA/DH or sub-224-bit EC.
- ``unknown``: the name does not match any known family.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

CATEGORIES = ("pqc", "acceptable", "flagged", "deprecated", "unknown")


@dataclass
class Verdict:
    category: str
    reason: str = ""
    cnsa_status: str = "unknown"


# Substrings (on the alnum-normalized name) that mark CNSA 2.0 or
# pre-standard PQC material. Checked first: hybrid groups such as
# X25519MLKEM768 must resolve to pqc, not flagged.
_PQ_SUBSTRINGS = (
    "mlkem", "mldsa", "slhdsa", "hashmldsa",
    "kyber", "dilithium", "sphincs", "falcon",
    "classicmceliece", "sntrup",
)
# Short scheme names matched at token starts, not as substrings:
# "lms" inside FILMS or helmstream must not read as post-quantum,
# and "sm4" inside wasm2 must not read as a GOST/SM algorithm.
_PQ_TOKEN_PREFIXES = ("lms", "xmss", "bike", "hqc", "mayo", "snova", "ntru")

# Deprecated primitives: substring checks on the normalized name.
_DEPRECATED_SUBSTRINGS = (
    "sha1", "md5", "rc4", "rc2", "blowfish", "idea", "cast5",
)
_DEPRECATED_TOKENS = {
    "des", "3des", "desede", "des3", "threedes", "null", "enull", "export",
    "exp", "anon", "adh", "aeadh", "bf",
}
_DEPRECATED_DH_RE = re.compile(r"group[125](?![0-9])")
_DH_SMALL_RE = re.compile(r"(?:ffdhe|dh)(512|768|1024|1536)")
_DEPRECATED_PROTOCOLS = {
    "sslv2", "sslv3", "sslv23", "tlsv1", "tlsv10", "tlsv11", "tls1",
    "tls10", "tls11", "dtlsv10", "dtls10", "dtlsv1",
}
_DEPRECATED_CURVES = (
    "secp112", "secp128", "secp160", "secp192", "prime192",
    "sect163", "sect193",
)

# Acceptable protocol versions.
_ACCEPTABLE_PROTOCOLS = {
    "tlsv12", "tlsv13", "tls12", "tls13",
    "dtlsv12", "dtlsv13", "dtls12", "dtls13",
}

# EC curves the NSA list leaves in place.
_EC_ACCEPT_SUBSTRINGS = (
    "secp384r1", "secp521r1", "nistp384", "nistp521",
)
_EC_ACCEPT_TOKENS = {"p384", "p521"}

# Indicators that a name refers to an elliptic-curve algorithm at
# all. Used after the acceptable and deprecated curve checks.
_EC_INDICATORS = (
    "secp", "prime256", "prime239", "nistp", "sect", "c2pnb",
    "c2tnb", "brainpool", "curve25519", "curve448", "x25519",
    "x448", "ed25519", "ed448", "ecdh", "ecdsa", "gost",
    "p256", "p384", "p521", "p224", "p192", "p160", "p128", "p112",
)

# DH key-exchange indicators.
_DH_ACCEPT_SUBSTRINGS = (
    "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192",
    "group15", "group16", "group17", "group18",
    "dh3072", "dh4096", "dh6144", "dh8192",
)
_DH_FLAGGED_SUBSTRINGS = ("ffdhe2048", "group14", "dh2048")
_DH_INDICATORS = ("ffdhe", "diffiehellman", "modp", "group", "dh")

# Pairing-based and other non-CNSA families.
_PAIRING_SUBSTRINGS = (
    "bn254", "bn256", "bn512", "bn128", "bls12", "bls13",
    "bls24", "bls48", "ipm", "atepairing",
)
_GOST_SUBSTRING = "gost"
_SM_TOKEN_PREFIXES = ("sm2", "sm3", "sm4", "sm9")


def _has_pq_material(n: str, toks: set[str]) -> bool:
    if any(p in n for p in _PQ_SUBSTRINGS):
        return True
    return any(
        t.startswith(_PQ_TOKEN_PREFIXES) for t in toks
    )

# Cipher-suite tokens that route a name to the symmetric/hash path.
_CIPHER_NAME_PREFIXES = (
    "aes", "aria", "camellia", "seed", "idea", "blowfish",
    "cast5", "cast6", "twofish", "serpent", "sm4", "chacha",
    "rc2", "rc4", "rc5", "des", "3des", "threedes", "salsa",
)
_CIPHER_DEPRECATED_TOKENS = _DEPRECATED_TOKENS | {
    "md5", "sha1", "sha", "ssl", "sslv2", "sslv3",
    "rc4", "rc2", "idea", "blowfish", "cast5",
}
_MODERN_PRIMITIVE_PREFIXES = (
    "aes", "aria", "camellia", "chacha", "salsa", "poly1305", "gcm",
    "ccm", "cbc", "ctr", "cfb", "ofb", "hmac", "sha2",
    "sha3", "shake", "cshake", "kmac", "turboshake",
    "hkdf", "argon2", "scrypt", "pbkdf2", "bcrypt", "umac",
    "blake", "twofish", "serpent", "seed", "cast6",
)
_MODERN_PRIMITIVE_TOKENS = {
    "sha256", "sha384", "sha512", "sha2", "sha3", "hmac",
}


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _tokens(name: str) -> set[str]:
    return {t for t in re.split(r"[^a-z0-9]+", name.lower()) if t}


def _has_cipher_name(toks: set[str]) -> bool:
    return any(
        t.startswith(_CIPHER_NAME_PREFIXES) for t in toks
    )


def _cipher_verdict(toks: set[str]) -> Verdict | None:
    """Classify a cipher/MAC suite name, or None if not one."""
    if not _has_cipher_name(toks):
        return None
    if toks & _CIPHER_DEPRECATED_TOKENS:
        return Verdict(
            "deprecated",
            "cipher suite uses a deprecated primitive",
        )
    if any(
        t.startswith(_MODERN_PRIMITIVE_PREFIXES)
        or t in _MODERN_PRIMITIVE_TOKENS
        for t in toks
    ):
        return Verdict(
            "acceptable",
            "modern symmetric/hash primitive; not CNSA-listed "
            "but quantum-adequate",
        )
    return Verdict("unknown", "cipher suite with unrecognized tokens")


def _rsa_verdict(key_size: int) -> Verdict:
    if key_size >= 3072:
        return Verdict("acceptable", "RSA >= 3072 (CNSA 1.0)")
    if key_size >= 2048:
        return Verdict(
            "flagged",
            f"RSA-{key_size} below CNSA 1.0 minimum of 3072 "
            "(NSA PP-26-4956)",
        )
    if key_size > 0:
        return Verdict("deprecated", f"RSA-{key_size} is breakable")
    return Verdict(
        "flagged",
        "RSA key size undetermined; CNSA 1.0 requires >= 3072",
    )


# Curve sizes spelled in the name itself, across the common
# notations (secp192r1, prime192v1, nistp192, P-192, p192, sect163r2).
_EC_BITS_RE = re.compile(
    r"(?:secp|prime|nistp|sect|p)(112|128|160|163|192|193|224|239|256|384|521)(?!\d)"
)


def _ec_bits_from_name(n: str) -> int:
    m = _EC_BITS_RE.search(n)
    return int(m.group(1)) if m else 0


def _ec_verdict(n: str, toks: set[str], key_size: int) -> Verdict:
    if (
        any(s in n for s in _EC_ACCEPT_SUBSTRINGS)
        or n in {"p384", "p521"}
        or toks & _EC_ACCEPT_TOKENS
    ):
        return Verdict("acceptable", "NIST P-384/P-521 (CNSA 1.0)")
    bits = _ec_bits_from_name(n)
    if (bits and bits < 224) or any(s in n for s in _DEPRECATED_CURVES):
        return Verdict("deprecated", "sub-224-bit EC curve")
    if key_size and key_size < 224:
        return Verdict("deprecated", f"EC key size {key_size} < 224")
    return Verdict(
        "flagged",
        "ECC outside P-384/P-521 is non-compliant per NSA PP-26-4956",
    )


def _dh_verdict(n: str) -> Verdict:
    if _DEPRECATED_DH_RE.search(n) or _DH_SMALL_RE.search(n):
        return Verdict("deprecated", "DH group below 2048 bits")
    if any(s in n for s in _DH_ACCEPT_SUBSTRINGS):
        return Verdict("acceptable", "DH >= 3072 (CNSA 1.0)")
    if any(s in n for s in _DH_FLAGGED_SUBSTRINGS):
        return Verdict(
            "flagged",
            "DH-2048 below CNSA 1.0 minimum of 3072",
        )
    return Verdict(
        "flagged",
        "DH group undetermined or below CNSA 1.0 minimum",
    )


def _classify(name: str, key_size: int = 0) -> Verdict:
    """Classify one algorithm or cipher-suite name.

    ``key_size`` refines RSA/EC/DH verdicts when the caller knows the
    key length; 0 means undetermined.
    """
    raw = (name or "").strip()
    if not raw:
        return Verdict("unknown", "empty algorithm name")
    n = _norm(raw)
    toks = _tokens(raw)

    if _has_pq_material(n, toks):
        return Verdict(
            "pqc",
            "CNSA 2.0 or pre-standard post-quantum algorithm",
        )
    if _GOST_SUBSTRING in n or any(
        t.startswith(_SM_TOKEN_PREFIXES) for t in toks
    ):
        return Verdict("flagged", "non-CNSA national algorithm suite")

    cv = _cipher_verdict(toks)
    if cv is not None:
        return cv

    # Deprecated checks run before family dispatch so e.g.
    # diffie-hellman-group14-sha1 resolves to deprecated, not flagged.
    if any(s in n for s in _DEPRECATED_SUBSTRINGS):
        if "sha1" in n:
            return Verdict("deprecated", "SHA-1 is broken")
        if "md5" in n:
            return Verdict("deprecated", "MD5 is broken")
        return Verdict("deprecated", "deprecated primitive")
    if toks & _DEPRECATED_TOKENS or any(
        s in n for s in ("anull", "enull", "export")
    ):
        return Verdict("deprecated", "deprecated cipher suite")
    if n in _DEPRECATED_PROTOCOLS or _DEPRECATED_DH_RE.search(n) \
            or _DH_SMALL_RE.search(n):
        return Verdict("deprecated", "deprecated protocol or DH group")
    if any(s in n for s in _DEPRECATED_CURVES):
        return Verdict("deprecated", "sub-224-bit EC curve")

    # Family dispatch.
    if "rsa" in n:
        return _rsa_verdict(key_size)
    if any(s in n for s in _PAIRING_SUBSTRINGS):
        return Verdict("flagged", "pairing-based cryptography")
    if any(s in n for s in ("ed25519", "ed448", "eddsa")):
        return Verdict("flagged", "EdDSA is non-compliant (NSA PP-26-4956)")
    if any(s in n for s in _EC_INDICATORS) and n != "ec":
        return _ec_verdict(n, toks, key_size)
    if any(s in n for s in _DH_INDICATORS):
        return _dh_verdict(n)
    # Token-anchored like the LMS/SM checks: "dsa" as a substring also
    # hits unrelated names such as CDSA. ECDSA tokens are EC, handled
    # above, and never start with dsa.
    if any(t.startswith(("dsa", "dss")) for t in toks):
        return Verdict("flagged", "DSA is non-compliant")

    if n in _ACCEPTABLE_PROTOCOLS:
        return Verdict("acceptable", "modern protocol version")
    if any(
        t.startswith(_MODERN_PRIMITIVE_PREFIXES)
        or t in _MODERN_PRIMITIVE_TOKENS
        for t in toks
    ) or any(s in n for s in (
        "sha224", "sha2224", "sha256", "sha384", "sha512", "sha3",
        "hkdf", "argon2", "scrypt", "pbkdf2",
    )):
        return Verdict(
            "acceptable",
            "modern hash/KDF primitive; quantum-adequate",
        )
    return Verdict("unknown", "unrecognized algorithm")


_RSA_NAME_SIZES = {
    "1024", "1536", "2048", "3072", "4096", "6144", "7680", "8192",
    "16384",
}


def _name_key_size(name: str) -> int:
    """RSA size encoded in the name itself, e.g. RSA-4096.

    The digest must follow ``rsa`` directly in the normalized name,
    so signature schemes like rsa-sha2-512 do not read as RSA-512.
    """
    m = re.search(r"rsa(\d{4,5})(?!\d)", _norm(name))
    if m and m.group(1) in _RSA_NAME_SIZES:
        return int(m.group(1))
    return 0


def _is_rfc10024_hybrid(n: str) -> bool:
    return any(
        s in n
        for s in (
            "x25519mlkem768",
            "secp256r1mlkem768",
            "p256mlkem768",
            "secp384r1mlkem1024",
            "mlkem768x25519",
            "mlkem1024x25519",
        )
    )


def _cnsa_status(name: str, key_size: int, verdict: Verdict) -> str:
    """Return the NSA PP-26-4956 alignment for a classified name.

    This is stricter than the scanner's broad triage category. ``pqc``
    means post-quantum material is present; it does not imply that the
    parameter set is CNSA 2.0-approved. Likewise, ``acceptable`` covers
    transitional or modern cryptography and is not a compliance claim.
    """
    n = _norm(name)
    toks = _tokens(name)
    category = verdict.category
    if category == "deprecated":
        return "deprecated"
    if category == "unknown":
        return "unknown"

    if category == "pqc":
        if _is_rfc10024_hybrid(n):
            return "rfc10024-hybrid"
        if n == "mlkem1024":
            return "cnsa2-approved"
        if n == "mldsa87":
            return "cnsa2-approved"
        if (
            "xmss" in n
            or re.search(r"(?:^|[^a-z])lms", name.lower())
            or any(t.startswith("lms") for t in toks)
        ):
            return "cnsa2-restricted"
        return "not-cnsa-listed"

    if category == "flagged":
        return "non-compliant"

    # Acceptable covers CNSA 1.0 stopgaps, modern symmetric primitives,
    # and protocol versions. Only exact parameter matches are marked as
    # approved; everything else remains a factual inventory item rather
    # than a compliance assertion.
    if re.fullmatch(r"(?:ssh)?rsa\d*", n):
        # Pure RSA names only. Cipher suites containing RSA fall
        # through to the suite checks below, not "unknown".
        return "cnsa1-approved" if key_size >= 3072 else "unknown"
    if any(s in n for s in _DH_ACCEPT_SUBSTRINGS):
        return "cnsa1-approved"
    if any(s in n for s in ("secp384r1", "nistp384")) or n == "p384":
        return "cnsa1-approved"
    if any(s in n for s in ("secp521r1", "nistp521")) or n == "p521":
        # PP-26-4956 Table II lists P-384, while its examples exclude
        # P-521 from the non-compliance examples. Do not call P-521
        # CNSA-approved; record it as outside the listed suites.
        return "not-cnsa-listed"
    if n in _ACCEPTABLE_PROTOCOLS:
        return "not-applicable"

    if n in {"sha384", "sha512"}:
        return "cnsa2-approved"
    if n in {"sha3384", "sha3512"}:
        return "cnsa2-restricted"
    if re.fullmatch(r"aes256(?:gcm|ccm|ctr|cbc)?", n):
        return "cnsa2-approved"
    if n == "tlsaes256gcmsha384":
        return "cnsa2-approved"
    if any(
        s in n
        for s in ("ecdhe", "dhe", "rsa", "sha256", "aes128", "aes192")
    ):
        return "not-cnsa-listed"
    # Only an explicit AES-256-GCM/CCM mode is an exact CNSA 2.0 match.
    # Other modes (ECB, CBC, CTR) and unrelated names merely containing
    # "aes256" stay unlisted rather than approved.
    if "aes256gcm" in n or "aes256ccm" in n:
        return "cnsa2-approved"
    return "not-cnsa-listed"


def classify(name: str, key_size: int = 0) -> Verdict:
    """Classify one algorithm and annotate exact CNSA alignment."""
    if not key_size:
        key_size = _name_key_size(name)
    verdict = _classify(name, key_size)
    verdict.cnsa_status = _cnsa_status(name, key_size, verdict)
    return verdict
