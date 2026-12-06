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
Materials document. It classifies certificates and private keys. It also
reads TLS configuration and binaries. Findings flag deprecated
directives and weak ciphers. They also flag old crypto libraries and
encrypted keys. The summary answers whether the tree contains
post-quantum material.

## Findings

Each finding names the endpoint and the check that fired. The observed
value and exposure rating are included. Ratings weigh secret lifetime
against handshake strength so long-lived internal services rank above
throwaway public endpoints.
