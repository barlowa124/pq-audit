"""Scan orchestration: TLS probe plus certificate policy checks."""

from __future__ import annotations

import datetime as dt
import ipaddress
import platform
import socket
from dataclasses import dataclass, field

from . import __version__
from . import cert as certmod
from . import policy
from . import tls as tlsmod

PQ_GROUPS = (
    "SecP384r1MLKEM1024",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
)
DEPRECATED_PROTOCOLS = ("TLS1.0", "TLS1.1")
SCAN_SCHEMA_VERSION = 1
NOT_ASSESSED = (
    "implementation-correctness",
    "production-traffic-share",
    "data-at-rest-coverage",
    "key-generation-quality",
    "side-channel-resistance",
    "organizational-compliance",
)


def scanner_metadata() -> dict:
    return {
        "pqaudit_version": __version__,
        "python_version": platform.python_version(),
        "openssl_version": tlsmod.openssl_version(),
        "openssl_supported_groups": list(tlsmod.local_tls_groups()),
    }


def resolve_addresses(host: str, port: int) -> list[str]:
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        infos = socket.getaddrinfo(bare, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    addresses: list[str] = []
    for info in infos:
        if not info or not info[4]:
            continue
        address = str(info[4][0])
        if address not in addresses:
            addresses.append(address)
    return addresses


def _probe_result_dict(result) -> dict:
    return {
        "ok": result.ok,
        "protocol": result.protocol,
        "cipher": result.cipher,
        "group": result.group,
        "verify": result.verify,
        "error": result.error,
        "error_class": getattr(result, "error_class", ""),
    }


@dataclass
class ScanReport:
    target: str
    findings: list[dict] = field(default_factory=list)
    cert: dict | None = None
    protocols: dict | None = None
    groups: dict | None = None
    group_results: dict | None = None
    cert_pem: str = ""
    errors: list[str] = field(default_factory=list)
    host: str = ""
    port: int = 0
    input_target: str = ""
    resolved_addresses: list[str] = field(default_factory=list)
    connected_address: str = ""
    observed_at: dt.datetime = field(
        default_factory=lambda: dt.datetime.now(dt.timezone.utc)
    )

    def to_dict(self) -> dict:
        host = self.host or _host_from_target(self.target)
        port = self.port
        if not port and self.target.count(":") == 1:
            _host, maybe_port = self.target.rsplit(":", 1)
            if maybe_port.isdigit():
                port = int(maybe_port)
        observed_at = self.observed_at
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=dt.timezone.utc)
        return {
            "schema_version": SCAN_SCHEMA_VERSION,
            "target": self.target,
            "target_evidence": {
                "input": self.input_target or self.target,
                "host": host,
                "port": port,
                "resolved_addresses": self.resolved_addresses,
                "connected_address": self.connected_address,
            },
            "observed_at": observed_at.isoformat().replace("+00:00", "Z"),
            "scanner": scanner_metadata(),
            "evidence": {
                "observed": [
                    "target_evidence",
                    "protocols",
                    "groups",
                    "cert identity and metadata",
                ],
                "inferred": [
                    "findings",
                    "cert.compliance",
                    "cert.cnsa_status",
                ],
                "not_assessed": list(NOT_ASSESSED),
            },
            "findings": self.findings,
            "cert": self.cert,
            "protocols": {
                k: _probe_result_dict(v)
                for k, v in (self.protocols or {}).items()
            },
            "groups": self.groups,
            "group_results": {
                k: _probe_result_dict(v)
                for k, v in (self.group_results or {}).items()
            },
            "errors": self.errors,
        }


def _finding(rule, severity, message):
    return {"rule": rule, "severity": severity, "message": message}


def _host_from_target(target: str) -> str:
    if target.startswith("["):
        end = target.find("]")
        return target[1:end] if end != -1 else target
    if target.count(":") == 1:
        host, maybe_port = target.rsplit(":", 1)
        if maybe_port.isdigit():
            return host
    return target


def _dnsname_match(pattern: str, hostname: str) -> bool:
    pattern = pattern.rstrip(".").lower()
    hostname = hostname.rstrip(".").lower()
    if not pattern or not hostname:
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if not suffix or "*" in suffix:
            return False
        prefix = hostname[: -len(suffix)].rstrip(".")
        return hostname.endswith("." + suffix) and prefix and "." not in prefix
    return pattern == hostname and "*" not in pattern


def _norm_ip(value):
    """Normalize an IP literal for SAN comparison.

    IPv4-mapped IPv6 forms (::ffff:1.2.3.4) compare unequal to the
    plain IPv4 address in ipaddress, so fold them before comparing.
    """
    ip = ipaddress.ip_address(value)
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped if mapped is not None else ip


def hostname_matches(info: certmod.CertInfo, hostname: str) -> bool:
    """RFC 6125-style SAN matching for DNS names and IP literals."""
    host = hostname.strip().strip("[]")
    if not host:
        return False
    try:
        host_ip = _norm_ip(host)
    except ValueError:
        host_ip = None
    if host_ip is not None:
        for value in info.san_ips:
            try:
                if _norm_ip(value) == host_ip:
                    return True
            except ValueError:
                continue
        return False
    return any(_dnsname_match(pattern, host) for pattern in info.san_dns)


def scan_cert_pem(
    pem: str, target: str, hostname: str | None = None
) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    try:
        info = certmod.inspect_pem(pem)
    except Exception as exc:  # noqa: BLE001 - report parse failure
        return {}, [
            _finding("CERT-PARSE", "high", f"certificate parse failed: {exc}")
        ]
    verdict = policy.classify(info.key_algorithm, info.key_size)
    cert_dict = {
        "subject": info.subject,
        "issuer": info.issuer,
        "fingerprint_sha256": info.fingerprint_sha256,
        "public_key_sha256": info.public_key_sha256,
        "san_dns": info.san_dns,
        "san_ips": info.san_ips,
        "not_after": info.not_after.isoformat() if info.not_after else None,
        "days_left": info.days_left,
        "sig_algorithm": info.sig_algorithm,
        "key_algorithm": info.key_algorithm,
        "key_size": info.key_size,
        "self_signed": info.self_signed,
        "is_ca": info.is_ca,
        "compliance": verdict.category,
        "cnsa_status": verdict.cnsa_status,
    }
    for f in info.findings:
        findings.append(_finding(f.rule, f.severity, f.message))
    expected = hostname if hostname is not None else _host_from_target(target)
    if expected and not hostname_matches(info, expected):
        findings.append(
            _finding(
                "CERT-NAME-MISMATCH",
                "high",
                f"certificate SAN does not cover {expected}",
            )
        )
    return cert_dict, findings


def analyze_protocols(protocols: dict, groups: dict) -> list[dict]:
    findings = []
    for label in DEPRECATED_PROTOCOLS:
        res = protocols.get(label)
        if res and res.ok:
            findings.append(
                _finding(
                    "TLS-DEPRECATED-PROTOCOL",
                    "high",
                    f"{label} handshake accepted",
                )
            )
    if protocols and not any(p.ok for p in protocols.values()):
        findings.append(
            _finding(
                "TLS-UNREACHABLE",
                "high",
                "no TLS handshake completed on any probed version",
            )
        )
        return findings
    pq_ok = [g for g in PQ_GROUPS if groups.get(g)]
    if pq_ok:
        findings.append(
            _finding(
                "TLS-PQC-READY",
                "info",
                f"hybrid PQ group accepted: {', '.join(pq_ok)}",
            )
        )
    elif groups and not any(groups.values()):
        t13 = protocols.get("TLS1.3")
        if t13 and t13.ok:
            findings.append(
                _finding(
                    "TLS-NO-GROUPS",
                    "high",
                    "TLS1.3 works but no probed group completed; "
                    "local openssl may lack PQ group support",
                )
            )
        else:
            findings.append(
                _finding(
                    "TLS-NO-PQC",
                    "medium",
                    "TLS1.3 unavailable; hybrid PQ groups need TLS1.3",
                )
            )
    else:
        findings.append(
            _finding(
                "TLS-NO-PQC",
                "medium",
                "no ML-KEM hybrid group accepted; harvest-now-decrypt-later exposure",
            )
        )
    return findings


def format_target(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def scan_target(
    host: str,
    port: int = 443,
    do_probe: bool = True,
    input_target: str | None = None,
) -> ScanReport:
    canonical = format_target(host, port)
    rep = ScanReport(
        target=canonical,
        host=host,
        port=port,
        input_target=input_target or canonical,
    )
    if not do_probe:
        rep.errors.append("probe disabled")
        return rep
    rep.resolved_addresses = resolve_addresses(host, port)
    tls = tlsmod.probe(host, port)
    rep.connected_address = tls.connected_address
    rep.groups = tls.groups
    rep.group_results = tls.group_results
    rep.protocols = {k: v for k, v in tls.protocols.items()}
    rep.cert_pem = tls.cert_pem
    if tls.cert_error:
        rep.errors.append(f"cert fetch: {tls.cert_error}")
    if tls.cert_pem:
        rep.cert, cert_findings = scan_cert_pem(
            tls.cert_pem, rep.target, hostname=host
        )
        rep.findings.extend(cert_findings)
    rep.findings.extend(analyze_protocols(tls.protocols, tls.groups))
    return rep
