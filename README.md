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
  cert.py      certificate parsing and checks
  report.py    findings and HNDL exposure rating
  cli.py       `pq-audit scan <host:port> [--watchlist file]`
tests/         pytest suite with local TLS fixtures
reports/       (gitignored) scan output
```

## Usage

```bash
pq-audit scan example.com:443
pq-audit scan --watchlist hosts.txt --json reports/$(date +%F).jsonl
```

## Findings

Each finding names the endpoint and the check that fired. The observed
value and exposure rating are included. Ratings weigh secret lifetime
against handshake strength so long-lived internal services rank above
throwaway public endpoints.
