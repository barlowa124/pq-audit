# Measurement model

pq-audit is a measurement plane in a cryptographic migration program. It records cryptographic material visible to an authorized scanner. Traffic-share measurement belongs to terminator telemetry. Implementation correctness belongs to cryptographic module evaluation. Compliance decisions belong to system owners.

## Evidence planes

| Plane | Evidence owner | Measurement |
|---|---|---|
| Live endpoint observation | pq-audit scan | Handshake outcome. Selected protocol. Selected cipher. Negotiated group. Certificate metadata. Probe failure class |
| Static cryptographic inventory | pq-audit inventory | Certificates. Keys. Configuration tokens. Crypto libraries. Package manifests. Filesystem findings |
| Production telemetry | TLS terminator or service-mesh operators | Distribution of negotiated parameters across real traffic over time |
| Cryptographic module evaluation | Implementation or vendor validation programs | Correctness. Interoperability. Key generation quality. Side-channel behavior |
| Program decision | System owner | Migration priority. Exception handling. Risk acceptance. Compliance determination |

A migration program needs all five planes. Agreement between them increases confidence. Disagreement can identify an inventory gap. It can also expose a rollout difference or a measurement-path difference.

## Evidence semantics

Machine-readable output should separate observation from interpretation.

| Value | Meaning |
|---|---|
| `observed` | Directly measured by the scanner or read from a presented object. |
| `inferred` | Derived from observed values by a deterministic rule. Policy category and CNSA alignment are inferred values. |
| `operator-attested` | Supplied by an operator or external system. It is not measured by pq-audit. |
| `not-assessed` | Outside the evidence produced by the scanner. |

Scan reports identify observed handshake evidence separately from inferred policy findings. The report marks properties outside scanner evidence as `not-assessed`.

| Property | Reason outside scan evidence |
|---|---|
| Implementation correctness | Requires cryptographic module evaluation |
| Production traffic share | Requires terminator telemetry |
| Data-at-rest coverage | Requires separate collectors |
| Key generation quality | Requires implementation evaluation |
| Side-channel resistance | Requires implementation evaluation |
| Organizational compliance | Requires an accountable owner decision |

Static inventory is observational evidence about files present at scan time. A service can load a certificate from another path. Configuration management can replace files after inventory. TLS can also terminate on another system.

## Scan evidence envelope

Each scan report should carry enough context for later comparison.

| Field group | Required evidence |
|---|---|
| Time | Scan time in UTC |
| Scanner | pq-audit version. Python version |
| TLS implementation | OpenSSL version. Locally supported TLS groups |
| Target | Input. Host. Port. Resolved addresses. Connected address when available |
| Probe failure | Structured failure class for each handshake probe |
| Certificate identity | Certificate fingerprint. Public-key fingerprint |
| Semantics | Observed fields. Inferred fields. Not-assessed properties |

A failed handshake is not proof that a server lacks support. The cause can be DNS failure or TCP failure. Timeout and local OpenSSL capability are also distinct cases. Certificate verification behavior can differ by path. Middlebox interference and server policy can produce similar output.

## Build order

| Order | Deliverable | Purpose |
|---|---|---|
| 1 | Scan evidence envelope | Makes snapshots comparable across time and scanner hosts |
| 2 | Structured failure classes | Prevents ambiguous negatives from becoming false evidence |
| 3 | Certificate and public-key fingerprints | Joins scan evidence with certificate evidence. Chain evidence. Inventory evidence |
| 4 | Snapshot comparison command | Detects regression or remediation between two reports |
| 5 | Scan-to-CBOM correlation | Connects runtime evidence with filesystem assets |
| 6 | Terminator telemetry ingestion | Measures real traffic share as a complement to probe capability |
| 7 | Data-at-rest collectors | Covers keys and configuration outside TLS endpoint scanning |
| 8 | Independent validation suite | Tests implementation correctness outside the scanner data path |
| 9 | Formal methodology document | Defines sampling. Repetition. Evidence handling. Decision ownership |

Items 1 through 3 belong in the scan report format. Items 4 through 9 require additional program systems or future commands.

## Comparison rules

Reports are point-in-time evidence. Compare scanner version before comparing results. Compare OpenSSL version and supported local groups. Check network source and resolved address. Check the original target input. A difference is a signal for investigation. It is not automatically a service regression.

For scheduled scans, retain every JSON or JSONL record. Do not keep only the latest result. Regression review needs the preceding evidence record and the scanner context that produced it.

## Compliance boundary

pq-audit can state that a probe completed with a named hybrid group. It can classify that value under the policy model. It cannot state that an organization complies with NSA PP-26-4956. That decision belongs to the accountable system owner. The owner review covers inventory coverage and migration scope. It also covers exceptions and implementation assurance. Operational telemetry supplies deployment context.
