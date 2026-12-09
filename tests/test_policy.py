"""Tests for the NSA PP-26-4956 / CNSA algorithm policy classifier."""

from __future__ import annotations

import pytest

from pqaudit import policy


def cat(name, key_size=0):
    return policy.classify(name, key_size).category


class TestPQCMaterial:
    @pytest.mark.parametrize("name", [
        "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
        "SLH-DSA-SHA2-128s", "HashML-DSA-65-SHA512",
        "X25519MLKEM768", "SecP256r1MLKEM768",
        "mlkem768x25519-sha256",
        "Kyber-768", "Dilithium-3", "SPHINCS+-SHA256-128f",
        "XMSS-SHA2_10_256",
    ])
    def test_pqc_names(self, name):
        assert cat(name) == "pqc"


class TestFlaggedAlgorithms:
    @pytest.mark.parametrize("name,size", [
        ("RSA", 2048), ("ssh-rsa", 0),
        ("EC-secp256r1", 256), ("EC-prime256v1", 256),
        ("P-256", 0), ("secp256k1", 256), ("brainpoolP256r1", 256),
        ("Ed25519", 256), ("Ed448", 456), ("ssh-ed25519", 256),
        ("DSA", 2048), ("DSA", 1024), ("ssh-dss", 1024), ("dh", 0),
        ("X25519", 0), ("curve25519-sha256", 0), ("x448", 0),
        ("ffdhe2048", 0), ("diffie-hellman-group14-sha256", 0),
        ("ecdsa-sha2-nistp256", 0), ("nistp256", 0),
        ("BLS12-381", 0), ("BN254", 0), ("bn256", 0),
        ("sm2", 0), ("sm4-ctr", 0), ("gost3410", 0),
        ("sect571r1", 0), ("secp224r1", 224),
        ("rsa-sha2-512", 0),
    ])
    def test_flagged(self, name, size):
        assert cat(name, size) == "flagged"


class TestDeprecatedAlgorithms:
    @pytest.mark.parametrize("name,size", [
        ("RSA", 1024), ("RSA", 512), ("RSA", 2047),
        ("EC-secp192r1", 192), ("prime192v1", 192),
        ("secp160r1", 160), ("sect163k1", 163),
        ("diffie-hellman-group1-sha1", 0),
        ("diffie-hellman-group2-sha1", 0),
        ("diffie-hellman-group5-sha1", 0),
        ("ffdhe1024", 0), ("dh1024", 0),
        ("hmac-sha1", 0), ("sha1", 0), ("md5", 0),
        ("ECDHE-RSA-AES128-SHA", 0),
        ("ADH-AES128-SHA", 0),
        ("EXP-EDH-RSA-DES-CBC-SHA", 0),
        ("3des-cbc", 0), ("DES-CBC3-SHA", 0),
        ("RC4-SHA", 0), ("NULL-SHA", 0),
        ("TLSv1.0", 0), ("TLSv1.1", 0), ("SSLv3", 0), ("SSLv2", 0),
        ("TLS1.0", 0), ("TLS1.1", 0), ("tls1_0", 0), ("SSLv23", 0),
        ("AES256-SHA", 0), ("CAMELLIA128-SHA", 0),
        ("P-192", 0), ("P-160", 0), ("EC-P128", 0), ("nistp160", 0),
        ("p112", 0),
    ])
    def test_deprecated(self, name, size):
        assert cat(name, size) == "deprecated"


class TestAcceptableAlgorithms:
    @pytest.mark.parametrize("name,size", [
        ("RSA", 3072), ("RSA", 4096), ("RSA", 8192),
        ("EC-secp384r1", 384), ("EC-secp521r1", 521),
        ("P-384", 0), ("P-521", 0), ("nistp384", 0), ("nistp521", 0),
        ("ffdhe3072", 0), ("ffdhe4096", 0), ("ffdhe8192", 0),
        ("diffie-hellman-group15-sha512", 0),
        ("diffie-hellman-group16-sha512", 0),
        ("diffie-hellman-group18-sha512", 0),
        ("dh3072", 0), ("dh4096", 0),
        ("ECDHE-RSA-AES128-GCM-SHA256", 0),
        ("ECDHE-ECDSA-AES256-GCM-SHA384", 0),
        ("DHE-RSA-AES256-SHA256", 0),
        ("TLS_AES_256_GCM_SHA384", 0),
        ("TLS_AES_128_CCM_SHA256", 0),
        ("TLS_CHACHA20_POLY1305_SHA256", 0),
        ("AES256-SHA256", 0), ("AES128-CTR", 0), ("aes256-gcm", 0),
        ("CAMELLIA128-SHA256", 0), ("ARIA128-GCM", 0),
        ("hmac-sha2-256", 0), ("hmac-sha2-512", 0),
        ("sha256", 0), ("sha384", 0), ("sha512", 0), ("sha3-256", 0),
        ("SHAKE128", 0), ("SHAKE256", 0), ("cSHAKE128", 0),
        ("KMAC128", 0), ("KMAC256", 0),
        ("hkdf-sha256", 0), ("argon2id", 0), ("pbkdf2", 0),
        ("TLSv1.2", 0), ("TLSv1.3", 0), ("DTLSv1.2", 0),
    ])
    def test_acceptable(self, name, size):
        assert cat(name, size) == "acceptable"


class TestUnknown:
    @pytest.mark.parametrize("name", [
        "", "  ", "some-custom-thing", "FOOBAR-123",
        "ec", "kex-custom", "CDSA",
    ])
    def test_unknown(self, name):
        assert cat(name) == "unknown"


class TestCNSAStatus:
    def test_cnsa2_parameters_are_exact(self):
        assert policy.classify("ML-KEM-1024").cnsa_status == "cnsa2-approved"
        assert policy.classify("ML-DSA-87").cnsa_status == "cnsa2-approved"
        assert policy.classify("ML-KEM-768").cnsa_status == "not-cnsa-listed"
        assert policy.classify("ML-DSA-65").cnsa_status == "not-cnsa-listed"
        assert policy.classify("SLH-DSA-SHA2-128s").cnsa_status == "not-cnsa-listed"

    def test_hybrid_tls_groups_are_not_pure_cnsa2(self):
        v = policy.classify("X25519MLKEM768")
        assert v.category == "pqc"
        assert v.cnsa_status == "rfc10024-hybrid"

    def test_cnsa1_transitional_parameters(self):
        assert policy.classify("RSA", 3072).cnsa_status == "cnsa1-approved"
        assert policy.classify("RSA", 2048).cnsa_status == "non-compliant"
        assert policy.classify("EC-secp384r1", 384).cnsa_status == "cnsa1-approved"
        assert policy.classify("X25519").cnsa_status == "non-compliant"

    def test_symmetric_and_hash_parameters(self):
        assert policy.classify("aes256-gcm").cnsa_status == "cnsa2-approved"
        assert policy.classify("TLS_AES_256_GCM_SHA384").cnsa_status == "cnsa2-approved"
        assert policy.classify("AES256-SHA256").cnsa_status == "not-cnsa-listed"
        assert policy.classify("AES128-CTR").cnsa_status == "not-cnsa-listed"
        assert policy.classify("sha384").cnsa_status == "cnsa2-approved"
        assert policy.classify("sha256").cnsa_status == "not-cnsa-listed"


class TestReasons:
    def test_reason_present_for_known(self):
        v = policy.classify("ML-KEM-768")
        assert v.reason
        v = policy.classify("P-256")
        assert "P-256" in v.reason or "384" in v.reason

    def test_key_size_drives_rsa(self):
        assert cat("RSA", 3072) == "acceptable"
        assert cat("RSA", 2048) == "flagged"
        assert cat("RSA", 1024) == "deprecated"

    def test_cipher_suite_does_not_inherit_rsa_flag(self):
        # ECDHE-RSA cipher names carry no key size; the RSA branch
        # must not fire on cipher-suite strings.
        assert cat("ECDHE-RSA-AES256-GCM-SHA384") == "acceptable"


class TestTokenBoundaries:
    def test_substring_false_positives(self):
        # "lms" inside ordinary words is not LMS, and "sm2" inside
        # wasm2 is not an SM2 algorithm.
        for name in ("FILMS-CIPHER", "helmstream", "wasm2-cipher"):
            assert cat(name) != "pqc"
            assert cat(name) != "flagged"

    def test_short_pq_scheme_names_still_match(self):
        for name in ("LMS-SHA256_10_256", "XMSS-SHA2_10_256",
                     "BIKE-L1", "HQC-128", "MAYO-1"):
            assert cat(name) == "pqc", name


class TestFifthPassRegressions:
    @pytest.mark.parametrize("name", [
        "RC4", "RC2-CBC", "IDEA-CBC", "BLOWFISH-CBC", "CAST5-CBC",
        "BF-CBC", "ThreeDES",
    ])
    def test_broken_ciphers_are_deprecated(self, name):
        # The cipher-suite path used to short-circuit these to
        # "acceptable" (via the CBC mode token) or "unknown".
        assert cat(name) == "deprecated", name

    def test_rsa_size_in_name(self):
        assert cat("RSA-4096") == "acceptable"
        assert policy.classify("RSA-4096").cnsa_status == "cnsa1-approved"
        assert cat("RSA4096") == "acceptable"
        assert cat("RSA-1024") == "deprecated"

    def test_rsa_sig_scheme_is_not_a_key_size(self):
        assert cat("rsa-sha2-512") == "flagged"

    def test_rsa_cipher_suite_cnsa_status_not_unknown(self):
        v = policy.classify("ECDHE-RSA-AES256-SHA384")
        assert v.category == "acceptable"
        assert v.cnsa_status == "not-cnsa-listed"

    def test_openssl_p256_hybrid_alias(self):
        v = policy.classify("P256MLKEM768")
        assert v.category == "pqc"
        assert v.cnsa_status == "rfc10024-hybrid"


class TestSeventhPassRegressions:
    def test_cnsa_aligned_rfc10024_hybrid_status(self):
        v = policy.classify("SecP384r1MLKEM1024")
        assert v.category == "pqc"
        assert v.cnsa_status == "rfc10024-hybrid"

    @pytest.mark.parametrize("name", [
        "umac-64@openssh.com", "umac-128@openssh.com",
        "umac-64-etm@openssh.com", "umac-128-etm@openssh.com",
    ])
    def test_openssh_umac_is_a_recognized_mac(self, name):
        # UMAC is a current MAC construction, not an unrecognized
        # algorithm family. It remains outside CNSA approval.
        v = policy.classify(name)
        assert v.category == "acceptable"
        assert v.cnsa_status == "not-cnsa-listed"

    @pytest.mark.parametrize("name", [
        "SHA-224", "SHA2-224",
    ])
    def test_sha224_is_acceptable(self, name):
        v = policy.classify(name)
        assert v.category == "acceptable"
        assert v.cnsa_status == "not-cnsa-listed"

    @pytest.mark.parametrize("name", [
        "BLAKE2b-512", "BLAKE2s-256", "BLAKE3",
    ])
    def test_blake_hashes_are_acceptable(self, name):
        v = policy.classify(name)
        assert v.category == "acceptable"
        assert v.cnsa_status == "not-cnsa-listed"

    @pytest.mark.parametrize("name", [
        "Twofish", "Serpent", "SEED", "CAST6",
    ])
    def test_legacy_modern_block_ciphers_are_acceptable(self, name):
        # Quantum-adequate symmetric primitives outside CNSA: the
        # acceptable/not-cnsa-listed bucket, not unrecognized.
        v = policy.classify(name)
        assert v.category == "acceptable"
        assert v.cnsa_status == "not-cnsa-listed"

    def test_aes256_ecb_is_not_cnsa2_approved(self):
        # ECB is not a CNSA 2.0 mode; a name merely containing
        # "aes256" must not earn exact-approval by substring.
        v = policy.classify("AES-256-ECB")
        assert v.category == "acceptable"
        assert v.cnsa_status == "not-cnsa-listed"
        assert policy.classify("aes256-gcm").cnsa_status == (
            "cnsa2-approved")


class TestEvidenceHardeningRegressions:
    def test_openssl_p384_hybrid_alias(self):
        v = policy.classify("P384MLKEM1024")
        assert v.category == "pqc"
        assert v.cnsa_status == "rfc10024-hybrid"

    def test_non_tls_openssh_hybrid_is_not_rfc10024(self):
        v = policy.classify("MLKEM1024X25519")
        assert v.category == "pqc"
        assert v.cnsa_status == "not-cnsa-listed"

    @pytest.mark.parametrize("name", ["SHA3-384", "SHA3-512"])
    def test_sha3_is_not_cnsa2_restricted_sha2(self, name):
        v = policy.classify(name)
        assert v.category == "acceptable"
        assert v.cnsa_status == "not-cnsa-listed"

    @pytest.mark.parametrize("name", ["AES256-CBC", "AES256-CTR"])
    def test_aes256_non_aead_modes_are_not_exact_cnsa_matches(self, name):
        v = policy.classify(name)
        assert v.category == "acceptable"
        assert v.cnsa_status == "not-cnsa-listed"
