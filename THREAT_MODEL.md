# Threat model

## Purpose

pq-audit measures visible TLS and cryptographic posture. It supports migration planning for systems whose confidentiality lifetime can extend into the cryptographically relevant quantum era. It is an audit aid. Program owners remain responsible for authorization. Interpretation and remediation also remain owner responsibilities.

## Authorized use

Run scans only against infrastructure you own or are authorized to assess. A scan creates ordinary TLS connections. Rates are low because each endpoint receives a small fixed matrix of probes. Even low-rate scanning can violate a provider or network policy without authorization.

## Adversaries considered

The primary adversary records encrypted traffic now and stores it for later decryption. Quantum-vulnerable key establishment is the target. X25519 and ECDH are examples. RSA key transport and finite-field DH are also examples. A second adversary exploits weak or obsolete cryptography during the current lifetime of the system. Operational misuse is also in scope. Expired certificates and wrong hostnames are examples. Weak CA constraints and unintended deprecated protocol acceptance are also examples.

## Assets

Session confidentiality is the primary asset. Server identity and certificate-chain integrity are also assets. Inventory confidentiality matters because output can disclose internal hostnames and paths. Private keys are sensitive assets and are never copied into reports.

## Security properties

The scanner leaves session plaintext inaccessible. Private keys are not exercised. Protocol implementations are not exploited. Output records handshake outcomes. Certificate metadata and filesystem evidence are recorded. Policy classifications are included.

Certificate self-signed status requires subject equality and a valid signature under the certificate public key. Hostname evaluation uses DNS SAN matching for hostnames and IP SAN matching for IP literals. Chain validation can use explicit trust anchors. A CA directory can also be used. Certifi is the default source.

## Limits

A scan reflects the path and OpenSSL build used by the scanner. It does not represent every client or every edge location. A completed probe proves capability for that probe. It does not measure traffic share. Static inventory shows what exists on disk. Runtime negotiation can differ.

The scanner is not a certification authority. `cnsa_status` is a deterministic mapping from names and parameters observed by the tool. Implementation correctness requires separate evaluation. Side-channel resistance and key generation quality also require separate evaluation. Organizational approval remains outside the tool.

## Data handling

Reports may contain hostnames and certificate subjects. File paths and public-key metadata may also appear. Policy findings are included. Store reports with the same care as other infrastructure inventory. Redact reports before sharing outside the authorized boundary.

Private-key files may be inspected to identify type and size. Key bytes are not copied into output. Encrypted private keys are marked as encrypted when detected. Malformed or unsupported files become parse errors.

## Supply-chain and execution considerations

The scanner uses Python. It also uses the cryptography package and certifi. The local OpenSSL executable performs probes. Results depend on those components. Install from trusted package sources. Review dependency updates. The OpenSSL version and supported groups should be recorded with scan results.

## Failure behavior

A failed handshake is evidence of non-support only after network failure and scanner limitations are excluded. Verification failure is distinguished from connection failure where OpenSSL exposes enough detail. Scan operators should confirm important negatives with a second independent method.
