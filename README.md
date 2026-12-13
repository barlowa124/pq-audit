# pq-audit

pq-audit is a TLS posture scanner with a post-quantum focus. Endpoint probing runs at handshake level. Certificate inspection and chain validation are included. Filesystem inventory covers cryptographic material on disk. Output is aimed at migration work driven by NSA advisory PP-26-4956 and the harvest-now-decrypt-later risk model.

NSA released PP-26-4956 with its December 2, 2026 announcement. The advisory makes cryptographic inventory the first immediate action. It applies to National Security System owners and operators, including vendors supporting those systems. They must record algorithms used for key establishment. Signature and certificate algorithms are included. Priority systems are flagged so the inventory can drive remediation order. The announcement also directs NSS owners and operators to prioritize implementation of Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) and identify quantum-vulnerable cryptographic dependencies. Pq-audit implements the scanner-owned evidence portion of that workflow.

Use it only on infrastructure you own or are authorized to assess. The probe sends normal TLS ClientHello messages and does not exploit services. See `THREAT_MODEL.md` for scope and data-handling assumptions.

## Status

Early research tooling. Endpoint scans have regression tests. Certificate inspection has regression tests. Chain validation has regression tests. Watchlist scans have regression tests. CycloneDX inventory output has regression tests. Group probing depends on the groups supported by the local OpenSSL build.

## Install

```bash
python -m pip install -e .
```

The package installs both `pq-audit` and `pqaudit`. Python 3.11 or newer is required.

## Commands

```bash
pq-audit scan example.com
pq-audit scan example.com:8443 --json reports/example.json
pq-audit scan --watchlist hosts.txt --json reports/$(date +%F).jsonl
pq-audit cert server.pem
pq-audit chain fullchain.pem --root roots.pem --name example.com
pq-audit inventory /etc/ssl --json cbom.json
pq-audit compare reports/before.json reports/after.json --json reports/compare.json
```

Watchlist files contain one target per line. Blank lines and lines starting with `#` are ignored. Watchlist JSON output is JSON Lines, one scan object per target.

`scan` reports protocol versions and cipher suites. It records negotiated groups. Certificate posture and hostname coverage are included. Deprecated protocol acceptance is flagged. ML-KEM hybrid group support is reported.

Scan JSON output carries `schema_version` and `observed_at`. Scanner metadata records pq-audit and Python versions. It also records the OpenSSL version and local group support. `target_evidence` records input and connection context. `group_results` keeps per-probe error classes. The `evidence` object separates observed fields from inferred fields. It also lists not-assessed properties. Certificate output includes certificate and public-key fingerprints. Chain output includes parallel fingerprint arrays.

`cert` reports key usage and extended key usage. Name constraints are included. Signature and public-key algorithms are shown. Validity state is checked. Policy category and CNSA alignment are included.

`chain` validates a PEM bundle against trust anchors. The first certificate is the leaf. Later certificates are presented intermediates. Anchors can come from a `--root` file. A `--ca-dir` directory is also accepted. Certifi is used when no anchor is supplied. Validation covers signatures and validity time. Name constraints and hostname matching are checked. Extended key usage is checked for the selected server or client role. An IP SAN leaf validates against an IP literal name. The same applies when no name is supplied and the leaf has an IP SAN but no DNS SAN.

`inventory` walks a directory and writes a CycloneDX 1.6 CBOM. Certificates and private keys become cryptographic assets. Configuration-derived algorithm names become algorithm or protocol components. CycloneDX-valid output uses namespaced properties for pqaudit-specific findings and compliance details.

`compare` reads two scan JSON reports for the same target. It reports group transitions and protocol transitions. Certificate policy transitions and finding changes are included. Scanner context differences are separated because they can explain probe divergence. Network context differences receive the same treatment. Negative probes count as capability evidence only when handshake rejection is recorded. The command exits 1 when a regression is present and 0 otherwise. Invalid input exits 2.

## PP-26-4956 mapping

| Advisory action | pq-audit evidence | Boundary |
|---|---|---|
| Inventory cryptographic use | `inventory` writes a CycloneDX CBOM covering certificates and keys. Configuration tokens and crypto libraries are also recorded. `scan` adds live TLS endpoint evidence. | Product ownership and operational-use context remain organization inputs. Mission criticality also remains an owner decision. |
| Validate TLS migration | `scan` records the selected protocol and cipher. It also records negotiated groups and deprecated-protocol acceptance. | A completed probe is evidence about that probe only. It does not measure production traffic share. Local OpenSSL support constrains the probe matrix. |
| Review certificate infrastructure | `cert` reports certificate algorithms and usage constraints. `chain` validates presented chains against trust anchors. `inventory` records static certificate evidence. | Reissuance and implementation correctness stay outside pq-audit. Private-key bytes stay outside reports. |
| Triage systems pending migration | Policy categories and `cnsa_status` mark quantum-vulnerable or non-CNSA material for migration review. `compare` detects regression or remediation between retained snapshots. | pq-audit is not a live network detection system. Risk acceptance and mitigation ownership stay with the system owner. |

## Policy model

The scanner separates triage category from exact NSA alignment. The triage category is a broad operational signal. `cnsa_status` is the stricter PP-26-4956 interpretation.

| Category | Meaning |
|---|---|
| `pqc` | Post-quantum material is present. This includes hybrid groups and non-CNSA parameter sets. |
| `acceptable` | Transitional or modern cryptography with no known break. This category makes no compliance assertion. |
| `flagged` | Quantum-vulnerable or non-CNSA material that PP-26-4956 migration work should prioritize. |
| `deprecated` | Broken or obsolete independent of the quantum transition. |
| `unknown` | The name does not match a known family. |

| `cnsa_status` | Meaning |
|---|---|
| `cnsa2-approved` | Exact CNSA 2.0 algorithm and parameter. Examples are ML-KEM-1024 and ML-DSA-87. AES-256 is included. SHA-384 and SHA-512 are included. |
| `cnsa2-restricted` | CNSA 2.0 material limited to specific uses. LMS and XMSS are restricted to firmware & software signing. |
| `rfc10024-hybrid` | TLS 1.3 hybrid key agreement using an RFC 10024 classical plus ML-KEM combination. |
| `cnsa1-approved` | Exact CNSA 1.0 transitional algorithm and parameter. Examples are RSA-3072 and P-384. |
| `not-cnsa-listed` | Real cryptography outside the listed CNSA suites. Examples are ML-KEM-768, ML-DSA-65, SLH-DSA, AES-128, SHA-256, and P-521. |
| `non-compliant` | Algorithm families called out for replacement under the advisory. |
| `deprecated` | Broken or obsolete algorithms and protocols. |
| `not-applicable` | Protocol versions. These are outside algorithm approval decisions. |
| `unknown` | Insufficient information to classify alignment. |

The distinction matters. ML-KEM-768 is post-quantum material, but PP-26-4956 lists ML-KEM-1024 as the CNSA 2.0 parameter. P-521 is treated cautiously because the advisory appendix lists P-384 while its examples exclude P-521 from the curves called out for replacement.

## Output handling

Reports can contain internal hostnames. File paths may appear in inventory output. Certificate subjects may appear in scan output. Key metadata may appear in both outputs. Keep reports inside the trust boundary unless those values are safe to share. The CBOM does not include private key material.

## Measurement model

`MEASUREMENT.md` defines the evidence planes around pq-audit. It separates scanner observations from inferred policy values. Traffic-share measurement belongs to terminator operators. Implementation evaluation belongs to validation programs. Compliance decisions belong to system owners.

## Limitations

- A completed group probe proves capability for that probe. Deployment share requires separate measurement.
- Certificate signature readiness and key-exchange readiness are separate migration problems.
- openssl probing depends on the local OpenSSL version and build options.
- Filesystem inventory is static evidence. It does not prove which algorithms a running service negotiates. Certificate compliance in inventory reflects the subject public key. The signature algorithm is recorded separately. Weak signature hashes surface as certificate findings.
- The CBOM is evidence for migration planning. It is not a compliance certification.

## Development

```bash
python -m pip install -e '.[dev]'
pytest -q
```

The test suite uses local `openssl s_server` fixtures and synthetic certificate hierarchies. CI runs the suite on Python 3.11 through 3.14.
