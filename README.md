# pq-audit

TLS posture scanner with a post-quantum focus. It probes endpoints at
handshake level. Reports cover protocol versions and certificate
details. Supported groups and hybrid ML-KEM key agreement are
included. Output feeds a personal inventory of where the operator's
traffic still depends on classical-only cryptography.

Authorized targets are the operator's own infrastructure plus a
configurable watchlist. See THREAT_MODEL.md for scope and attacker
model.

## Status

Early. The scanner CLI and certificate checks are implemented with
tests. Group probing is covered by a local openssl s_server fixture.
Scheduled rescans are planned.

## Layout

```tree
pqaudit/
  scan.py      endpoint probing orchestration
  tls.py       openssl s_client group and version probes
  cert.py      certificate parsing, checks, PQC OID detection
  pki.py       PEM bundles, trust stores, chain validation
  policy.py    NSA PP-26-4956 / CNSA algorithm classification
  report.py    findings and HNDL exposure rating
  cbom.py      directory inventory to CBOM JSON
  cli.py       `pq-audit scan|cert|chain|inventory`
tests/         pytest suite with local TLS fixtures
reports/       (gitignored) scan output
```

## Usage

```bash
pq-audit scan example.com:443
pq-audit scan --watchlist hosts.txt --json reports/$(date +%F).jsonl
pq-audit cert server.pem
pq-audit chain fullchain.pem --root roots.pem
pq-audit inventory /etc/ssl --json cbom.json
```

`chain` validates a certificate bundle against trust anchors. The first
PEM block is the leaf and later blocks are presented as intermediates.
Anchors come from `--root` PEM files or `--ca-dir` directories. The
certifi bundle loads by default. Path validation enforces signatures
and the validity window. Name constraints and extended key usage are
checked for the server or client role under test. `--name` overrides
the expected DNS name.

`cert` reports the certificate's extensions and identifies
post-quantum algorithms by their NIST CSOR object identifiers.

`inventory` walks a directory and writes a Cryptographic Bill of
Materials document. It classifies certificates and private keys,
including OpenSSH key blobs and passphrase-encrypted keys. It reads
TLS configuration and binaries. SSH material comes from ssh_config
algorithm lists and from OpenSSH key files. Key types come from
authorized_keys and known_hosts, with.pub files handled the same
way. Dependency manifests such as requirements.txt and
package.json are searched for crypto packages, with a note on
which carry post-quantum support.

Every discovered algorithm name is classified against the NSA
PP-26-4956 non-compliance list and the CNSA transition tiers.

| Category | Algorithms |
|---|---|
| `pqc` | ML-KEM, ML-DSA, SLH-DSA, HashML-DSA, XMSS, LMS, Kyber, Dilithium, Falcon, hybrid groups |
| `acceptable` | P-384, P-521, ffdhe3072, AES-256-GCM, ChaCha20-Poly1305, SHA-256, SHA-384, SHA-512, TLSv1.2, TLSv1.3 |
| `flagged` | P-256, other non-CNSA curves, X25519, EdDSA, DSA, RSA-2048, DH-2048, BLS12-381, GOST, SM2 |
| `deprecated` | Sub-2048 RSA and DH groups, sub-224-bit curves, SHA-1, MD5, RC4 suites, DES, 3DES, EXPORT, NULL, anon suites, SSLv3, TLSv1.0, TLSv1.1 |
| `unknown` | names matching no known family |

The JSON output carries a `compliance` rollup counting algorithm
references per category. `compliance-items` records each classified
algorithm with its path and reason. RSA names resolve through the
measured key size when a certificate supplies one. At 3072 bits or
more the verdict is `acceptable`. From 2048 through 3071 it is
`flagged`. Below that it is `deprecated`. A bare RSA name with no
measured size stays `flagged`. Findings flag deprecated protocol
directives and weak ciphers. Non-compliant algorithms produce
`CBOM-NONCOMPLIANT-ALGO` findings. Old crypto libraries and
encrypted keys keep their dedicated checks. The summary answers
whether the tree contains post-quantum material.

## Findings

Each finding names the endpoint and the check that fired. The observed
value and exposure rating are included. Ratings weigh secret lifetime
against handshake strength so long-lived internal services rank above
throwaway public endpoints.
