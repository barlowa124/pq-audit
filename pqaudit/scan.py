"""Scan orchestration: TLS probe plus certificate policy checks."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import cert as certmod
from . import tls as tlsmod

PQ_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768")
DEPRECATED_PROTOCOLS = ("TLS1.0", "TLS1.1")


@dataclass
class ScanReport:
    target: str
    findings: list[dict] = field(default_factory=list)
    cert: dict | None = None
    protocols: dict | None = None
    groups: dict | None = None
    cert_pem: str = ""
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "findings": self.findings,
            "cert": self.cert,
            "protocols": {
                k: {"ok": v.ok, "protocol": v.protocol, "cipher": v.cipher,
                    "group": v.group, "verify": v.verify, "error": v.error}
                for k, v in (self.protocols or {}).items()
            },
            "groups": self.groups,
            "errors": self.errors,
        }


def _finding(rule, severity, message):
    return {"rule": rule, "severity": severity, "message": message}


def scan_cert_pem(pem: str, target: str) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    try:
        info = certmod.inspect_pem(pem)
    except Exception as exc:  # noqa: BLE001 - report parse failure
        return {}, [
            _finding("CERT-PARSE", "high", f"certificate parse failed: {exc}")
        ]
    cert_dict = {
        "subject": info.subject,
        "issuer": info.issuer,
        "san_dns": info.san_dns,
        "san_ips": info.san_ips,
        "not_after": info.not_after.isoformat() if info.not_after else None,
        "days_left": info.days_left,
        "sig_algorithm": info.sig_algorithm,
        "key_algorithm": info.key_algorithm,
        "key_size": info.key_size,
        "self_signed": info.self_signed,
        "is_ca": info.is_ca,
    }
    for f in info.findings:
        findings.append(_finding(f.rule, f.severity, f.message))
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


def scan_target(host: str, port: int = 443, do_probe: bool = True) -> ScanReport:
    rep = ScanReport(target=f"{host}:{port}")
    if not do_probe:
        rep.errors.append("probe disabled")
        return rep
    tls = tlsmod.probe(host, port)
    rep.groups = tls.groups
    rep.protocols = {k: v for k, v in tls.protocols.items()}
    rep.cert_pem = tls.cert_pem
    if tls.cert_error:
        rep.errors.append(f"cert fetch: {tls.cert_error}")
    if tls.cert_pem:
        rep.cert, cert_findings = scan_cert_pem(tls.cert_pem, rep.target)
        rep.findings.extend(cert_findings)
    rep.findings.extend(analyze_protocols(tls.protocols, tls.groups))
    return rep
