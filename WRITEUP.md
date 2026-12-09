# PQ TLS posture of large public endpoints

December 2026. The scanner host ran OpenSSL 3.6.5.

## Method

`pq-audit scan` was run against HTTPS services that publish public endpoints. Each target was probed with TLS 1.2 and TLS 1.3. The TLS 1.3 group matrix offered one group at a time for X25519MLKEM768, X25519, P-256, P-384, and P-521. A positive result means the service completed a handshake for that probe. Population-level measurement requires separate telemetry. Edge consistency requires repeated measurement from more locations.

## Results from this host

| Endpoint | X25519MLKEM768 | X25519 | P-256 | P-384 | P-521 | TLS 1.3 cipher |
|---|---|---|---|---|---|---|
| cloudflare.com | yes | yes | yes | yes | yes | TLS_AES_256_GCM_SHA384 |
| google.com | yes | yes | yes | no | no | TLS_AES_256_GCM_SHA384 |
| github.com | no | yes | yes | no | no | TLS_AES_128_GCM_SHA256 |
| wikipedia.org | yes | yes | yes | yes | no | TLS_AES_128_GCM_SHA256 |

X25519MLKEM768 succeeded for every endpoint except GitHub. All four endpoints completed handshakes with X25519. The result is a snapshot from one client and one point in time. A content delivery network can vary behavior by edge location or rollout state.

## Interpretation

Hybrid TLS key agreement is now observable on large public services. This is operationally significant because harvest-now-decrypt-later exposure is tied to key establishment. Recorded X25519 traffic can become sensitive after cryptographically relevant quantum computers exist. A hybrid handshake gives the session an additional ML-KEM component.

Hybrid support is not identical to final CNSA alignment. X25519MLKEM768 uses ML-KEM-768. NSA PP-26-4956 identifies ML-KEM-1024 as the CNSA 2.0 parameter for general-purpose use. The advisory also points TLS deployments toward RFC 10024 hybrid key agreement as a transition measure. Pq-audit therefore reports this group as `rfc10024-hybrid` and does not call it `cnsa2-approved`.

Key establishment and certificate authentication are separate migration tracks. Public certificates can still use ECDSA P-256 signatures while the ephemeral key agreement uses a hybrid group. Inventory must cover certificate authorities and intermediates. Migration plans must also cover leaf certificates and TLS termination libraries. Client behavior and protocol policy need separate review.

## External context

NSA published PP-26-4956 in December 2026. The advisory calls for immediate inventory and migration planning. Inventory examples include DSA and EdDSA. They also include ECDH or ECDSA curves outside P-384 and P-521. Deprecated DH groups and pairing-based cryptography are included. The appendix tables list P-384 for CNSA 1.0 elliptic-curve use. Pq-audit treats P-521 conservatively as `not-cnsa-listed` because the exact CNSA 1.0 table lists P-384.

Chrome has announced a narrower CA trust change. Beginning March 15, 2027 UTC, Chrome intends to reject chains where any CA certificate uses ECDSA P-256. The announced change does not make every P-256 leaf certificate invalid. Subscriber certificates are outside that specific restriction at the time of writing.

Recent public claims about lattice weakness do not amount to practical attacks on deployed ML-KEM or ML-DSA parameters. The Anthropic formal-math work describes theoretical quasi-polynomial quantum algorithms under assumptions far from current machines. NIST has publicly stated that it assessed the work and remains confident in its post-quantum standards. NIST has also said that a revised deprecation timeline for quantum-vulnerable cryptography is coming. No revised date is assumed here.

Cloudflare has moved its fully post-quantum target from 2029 to the end of 2027 under Project Quantum Leap. Public endpoint observations are consistent with production hybrid TLS deployment. Customer-path coverage requires per-path measurement.

## Scanner lessons

The probes exposed practical requirements for an audit tool.

- OpenSSL 3.x brief output uses different field names and group formatting than older examples.
- Certificate identity must be checked against DNS SANs or IP SANs. Subject equality alone is not self-signature proof.
- PEM bundles can contain multiple certificates. Combined certificate and key files can contain both asset types.
- A broad post-quantum category is not a CNSA approval decision. Exact parameters matter.
- CBOM output must conform to CycloneDX. Nonstandard fields do not interoperate with downstream tooling.

The implementation in this repository addresses those cases. Endpoint scanning remains a measurement aid. Migration authority still requires organization-specific inventory. Dependency analysis and testing remain necessary. Final approval remains a program decision.

## References

| Source | Relevance |
|---|---|
| NSA press release, "NSA Pushes National Security Systems Toward Post-Quantum Cryptography" | Announcement context |
| NSA PP-26-4956, "Immediate Actions to Push Toward Post-Quantum" | Advisory requirements |
| IETF RFC 10024 | Hybrid TLS key agreement |
| Chrome Security Blog | P-256 CA certificate trust change |
| Cloudflare Project Quantum Leap announcement | Cloudflare migration target |
| NIST public statement on recent lattice-algorithm claims | Standards confidence assessment |
| Anthropic formal-math lattice-reduction repository | Theoretical lattice research context |
