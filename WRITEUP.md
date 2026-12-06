# Probing post-quantum readiness on live TLS endpoints

Early December 2026 gave TLS operators a busy news week. Anthropic
published Lean-formalized claims of quasi-polynomial quantum
algorithms for module lattices. The NSA told NSS owners to accelerate
PQC migration. NIST signaled a faster deprecation timeline for
quantum-vulnerable algorithms, and Cloudflare moved its fully
post-quantum target up two years. Chrome will stop trusting ECDSA
P-256 CA signatures in March 2027.

All of that raises a practical question for anyone running
infrastructure. Which of my endpoints negotiate post-quantum key
exchange today? PQC signatures in certificate chains are a separate
and earlier problem. The TLS key exchange is the part a scanner can
answer in one handshake.

## What the probe measures

`pqaudit scan` opens real TLS handshakes against a target and reports
three things:

- Which named groups the server accepts. The probe pins TLS 1.3 and
  asks for each group in turn, including the hybrid groups
  X25519MLKEM768 and SecP256r1MLKEM768 that carry ML-KEM-768 key
  encapsulation alongside a classical exchange.
- Which protocol versions still negotiate. TLS 1.0 and 1.1 support is
  flagged because those versions have no PQC path.
- Certificate posture. The report covers signature algorithm and key
  size. It also covers expiry and whether the signature layer looks
  post-quantum.

The group probe matters because "supports TLS 1.3" and "negotiates a
post-quantum group" are different claims. A server can run TLS 1.3
exclusively and still complete every handshake with X25519 only,
leaving recorded traffic open to a future quantum adversary.

## What live endpoints showed

A scan of four public endpoints on 2026-12-06:

| Endpoint | TLS 1.3 groups accepted | PQC key exchange |
|---|---|---|
| cloudflare.com | X25519MLKEM768, X25519, P-256, P-384, P-521 | yes |
| google.com | X25519MLKEM768, X25519, P-256 | yes |
| github.com | X25519, P-256 | no |
| wikipedia.org | X25519, P-256 | no |

The split tracks deployment reality over company size. Cloudflare and
Google serve hybrid ML-KEM to a large share of their traffic, while
GitHub and Wikimedia still terminate classical-only key exchange.
Every endpoint in the sample presents an ECDSA P-256 certificate.
PQC signatures in publicly trusted chains come later than PQC key
exchange, and the Chrome P-256 interstitial deadline is what forces
that side.

## Why the CBOM half exists

Scanning endpoints answers "is this host ready." It does not answer
"where does quantum-vulnerable cryptography live in my environment."
For migration work mandated by CNSA 2.0 timelines, that second
question is the inventory problem, and it is mostly a file problem.
Crypto material sits scattered across a filesystem. The scanner
classifies each form separately.

`pqaudit inventory` walks a directory and emits a Cryptographic Bill
of Materials JSON document. It classifies PEM and DER certificates.
Private keys get their own asset class. TLS configuration files are
read for protocol directives and cipher strings. Named groups and
certificate references are extracted as well. Binaries get
string-level crypto library detection. Findings flag deprecated
protocol directives and weak ciphers. Encrypted private keys and
crypto libraries with known vulnerabilities are also reported.

The December NSA advisory gave the inventory its second half. Every
algorithm name the scanner encounters is now classified against the
PP-26-4956 non-compliance list and the CNSA transition tiers.
Post-quantum algorithms report as `pqc`. RSA-3072,
P-384, and DH-3072 report as `acceptable` stopgaps. P-256, X25519,
Ed25519, DSA, RSA-2048, and pairing-based cryptography report as
`flagged`. SHA-1, RC4, and the TLSv1.0-1.1 protocol floor report
as `deprecated`. SSH configuration and key lists are inventoried
alongside TLS material, since the advisory covers SSH as well as
TLS. Dependency manifests get searched for crypto packages and
flagged when they carry PQ-capable or unmaintained libraries.

A scan of a real ~/.ssh directory illustrates the output. The
scan inventoried eight assets and produced eleven flagged
algorithm references with zero post-quantum material. Ed25519
and ssh-ed25519 key material accounts for most of the flagged
references. The known_hosts lists added ssh-rsa and
ecdsa-sha2-nistp256 entries. The ssh_config was inventoried and
contributed a crypto-file reference outside the scanned tree.
The compliance rollup counts references by category. Every
compliance item records where an algorithm appeared and why it
landed in its category. A scan of the system CA bundle
classified 357 certificates. The acceptable set held 288 and the
flagged set held 69. The flagged set includes every RSA-2048
root and each P-256 certificate authority key that the March
2027 Chrome interstitial targets.

The cert inspector reports the certificate's extension profile and
identifies post-quantum algorithms by their NIST CSOR object
identifiers. A self-signed ML-DSA test certificate produces ML-DSA-65
in both the signature and key fields. That is the detection path real
PQC certificates will take as CAs begin issuing them.

`pqaudit chain` closes the loop on path validation. Given a PEM
bundle and trust anchors, it runs the rust-backed verifier from the
cryptography package. The verifier enforces chain signatures and the
validity window. It also applies name constraints and extended key
usage for the server or client role under test.

## Limitations worth stating

- Group acceptance says nothing about deployment share. A server
  that accepts X25519MLKEM768 may still negotiate X25519 for most
  clients. The scanner reports capability.
- PQC signatures are absent from public Web PKI today. Endpoint
  readiness here covers key exchange only.
- The inventory scanner reads files, so a host can be clean on disk
  and still negotiate classical-only TLS.
- openssl s_client probing covers what the local openssl supports.
  Group coverage depends on the build.

## Reproduce

```bash
pip install -e .
pqaudit scan cloudflare.com
pqaudit inventory /etc/ssl --json cbom.json
pqaudit chain fullchain.pem --root roots.pem
```

The repository includes the test suite. Local openssl s_server
fixtures cover the probe path. Synthetic CA hierarchies cover chain
validation. A generated ML-DSA certificate covers the PQC OID
detection path.
