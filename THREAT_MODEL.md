# pq-audit threat model

## Scope

pq-audit scans TLS endpoints and reports cryptographic posture. Checks
cover protocol versions and certificate details. Supported groups get
probed, along with hybrid post-quantum key agreement such as
X25519MLKEM768. The motivation is harvest-now-decrypt-later.
Long-lived secrets need post-quantum-safe key exchange today.

The operator follows the post-quantum migration and wants a personal
inventory of where traffic still relies on classical-only handshakes.

Authorized targets are services on the operator's own infrastructure
and endpoints the operator runs credentials for. A configurable
watchlist may include public services. Probing stays at handshake
level. That means a ClientHello and a certificate fetch, which is what
any browser does on connect. No exploitation and no vulnerability
scanning happen beyond handshake metadata.

Out of scope are attacking endpoints and decrypting traffic.
Certificate issuance and mitigation deployment are also out. The tool
reports. The operator decides.

## Assets

- **Long-term confidentiality.** Data encrypted today under
  classical-only key exchange is exposed to future quantum
  decryption.
- **Certificate integrity.** Expired certificates break trust. So do
  self-signed or wrong-host ones, regardless of algorithm strength.
- **Own-service posture.** Which of the operator's endpoints still
  negotiate classical-only groups.

## Trust boundaries

1. **Network handshake.** ClientHello and ServerHello both cross the
   wire. Scanner and endpoint are the two parties. All fields are
   remote-controlled.
2. **Certificate chain.** Parsed with the `cryptography` library. A
   malicious certificate is just data to the parser.
3. **Report output.** Findings can reveal internal hostnames, so
   reports stay on local disk.

## Checks

- **Protocol floor.** TLS 1.2 is the minimum. Flag acceptance of TLS
  1.0 or 1.1.
- **Certificate.** Checks cover the key type and curve. Key size and
  expiry get checked too. SAN coverage and signature algorithm round
  it out. Flag SHA-1 or MD5 signatures.
- **Key exchange.** Check whether the server accepts X25519MLKEM768
  or another ML-KEM hybrid. Note which classical groups remain, such
  as secp256r1 or FFDHE.
- **Cipher suites.** Flag static RSA key transport. CBC-mode suites
  and NULL or EXPORT entries also get flagged.
- **HNDL exposure rating** per endpoint based on secret lifetime and
  handshake strength.

## Known limitations

- A handshake shows what the server offers. What clients negotiate
  depends on client-side configuration.
- Post-quantum support is rolling out, so absence today is a data
  point. Re-scan on a schedule.
- Group probing shells out to openssl s_client and is best-effort
  across versions.

## Validation cases

1. A local test server with a known openssl config must produce the
   expected flags.
2. An endpoint offering X25519MLKEM768 must not be flagged as
   classical-only.
3. A certificate signed with SHA-1 must flag the signature check.
4. TLS 1.0 acceptance must flag the protocol floor.
