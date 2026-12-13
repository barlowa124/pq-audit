"""Compare two pq-audit scan snapshots."""

from __future__ import annotations

import json
import os

from .scan import DEPRECATED_PROTOCOLS, PQ_GROUPS

COMPARE_SCHEMA_VERSION = 1
MAX_SCAN_REPORT_BYTES = 1024 * 1024

_CERT_COMPLIANCE_RANK = {
    "pqc": 0,
    "acceptable": 1,
    "flagged": 2,
    "deprecated": 3,
}

_CONTEXT_FIELDS = (
    "target_evidence.input",
    "target_evidence.host",
    "target_evidence.port",
    "target_evidence.resolved_addresses",
    "target_evidence.connected_address",
    "scanner.pqaudit_version",
    "scanner.python_version",
    "scanner.openssl_version",
    "scanner.openssl_supported_groups",
)


class CompareError(ValueError):
    pass


def validate_snapshot(payload, source: str) -> dict:
    if not isinstance(payload, dict):
        raise CompareError(f"{source}: scan report must be a JSON object")
    schema_version = payload.get("schema_version")
    if type(schema_version) is not int or schema_version != 1:
        raise CompareError(f"{source}: unsupported or missing scan schema_version")
    if not isinstance(payload.get("target"), str) or not payload["target"]:
        raise CompareError(f"{source}: scan report has no target")
    for field in ("groups", "protocols", "target_evidence", "scanner"):
        value = payload.get(field)
        if value is not None and not isinstance(value, dict):
            raise CompareError(f"{source}: {field} must be an object")
    cert = payload.get("cert")
    if cert is not None and not isinstance(cert, dict):
        raise CompareError(f"{source}: cert must be an object or null")
    findings = payload.get("findings")
    if findings is not None:
        if not isinstance(findings, list):
            raise CompareError(f"{source}: findings must be a list")
        if any(not isinstance(item, dict) for item in findings):
            raise CompareError(f"{source}: findings entries must be objects")
    errors = payload.get("errors")
    if errors is not None:
        if not isinstance(errors, list):
            raise CompareError(f"{source}: errors must be a list")
        if any(not isinstance(item, str) for item in errors):
            raise CompareError(f"{source}: errors entries must be strings")
    for group, value in (payload.get("groups") or {}).items():
        if type(value) is not bool:
            raise CompareError(f"{source}: groups.{group} must be boolean")
    for label, result in (payload.get("protocols") or {}).items():
        if not isinstance(result, dict):
            raise CompareError(f"{source}: protocols.{label} must be an object")
        if "ok" in result and type(result["ok"]) is not bool:
            raise CompareError(f"{source}: protocols.{label}.ok must be boolean")
    group_results = payload.get("group_results")
    if group_results is not None:
        if not isinstance(group_results, dict):
            raise CompareError(f"{source}: group_results must be an object")
        for label, result in group_results.items():
            if not isinstance(result, dict):
                raise CompareError(
                    f"{source}: group_results.{label} must be an object"
                )
    return payload


def load_scan_report(path: str) -> dict:
    try:
        if os.path.getsize(path) > MAX_SCAN_REPORT_BYTES:
            raise CompareError(f"{path}: scan report exceeds 1 MiB limit")
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CompareError(f"{path}: invalid JSON: {exc}") from exc
    except OSError as exc:
        raise CompareError(f"{path}: {exc}") from exc
    return validate_snapshot(payload, path)


def _get_path(report: dict, dotted: str):
    value = report
    for part in dotted.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def _context_value(value):
    if isinstance(value, list) and all(
        isinstance(item, (str, int, float)) for item in value
    ):
        return sorted(value, key=repr)
    return value


def _change(field, before, after, direction, severity, message):
    return {
        "field": field,
        "before": before,
        "after": after,
        "direction": direction,
        "severity": severity,
        "message": message,
    }


def _capability_negative(result) -> bool:
    return (
        isinstance(result, dict)
        and result.get("ok") is False
        and result.get("error_class") == "handshake-rejected"
    )


def _group_change(group, before, after, before_result, after_result):
    field = f"groups.{group}"
    if group in PQ_GROUPS:
        if before is True and after is not True:
            if _capability_negative(after_result):
                return _change(
                    field,
                    before,
                    after,
                    "regression",
                    "high",
                    f"hybrid PQ group support lost: {group}",
                )
            return _change(
                field,
                before,
                after,
                "changed",
                "info",
                f"hybrid PQ probe turned negative without capability evidence: {group}",
            )
        if before is not True and after is True:
            if _capability_negative(before_result):
                return _change(
                    field,
                    before,
                    after,
                    "remediation",
                    "medium",
                    f"hybrid PQ group support gained: {group}",
                )
            return _change(
                field,
                before,
                after,
                "changed",
                "info",
                f"hybrid PQ probe turned positive after an inconclusive negative: {group}",
            )
    return _change(
        field,
        before,
        after,
        "changed",
        "info",
        f"probe outcome changed for group: {group}",
    )


def _protocol_change(label, before, after, before_result, after_result):
    field = f"protocols.{label}.ok"
    if before is None or after is None:
        return _change(
            field,
            before,
            after,
            "changed",
            "info",
            f"probe coverage changed for {label}",
        )
    if label in DEPRECATED_PROTOCOLS:
        if before is not True and after is True:
            if _capability_negative(before_result):
                return _change(
                    field,
                    before,
                    after,
                    "regression",
                    "high",
                    f"deprecated protocol newly accepted: {label}",
                )
            return _change(
                field,
                before,
                after,
                "changed",
                "info",
                f"deprecated protocol probe turned positive after an inconclusive negative: {label}",
            )
        if before is True and after is not True:
            if _capability_negative(after_result):
                return _change(
                    field,
                    before,
                    after,
                    "remediation",
                    "medium",
                    f"deprecated protocol no longer accepted: {label}",
                )
            return _change(
                field,
                before,
                after,
                "changed",
                "info",
                f"deprecated protocol probe turned negative without capability evidence: {label}",
            )
    if label == "TLS1.3":
        if before is True and after is not True:
            if _capability_negative(after_result):
                return _change(
                    field,
                    before,
                    after,
                    "regression",
                    "high",
                    "TLS 1.3 handshake capability lost",
                )
            return _change(
                field,
                before,
                after,
                "changed",
                "info",
                "TLS 1.3 probe turned negative without capability evidence",
            )
        if before is not True and after is True:
            if _capability_negative(before_result):
                return _change(
                    field,
                    before,
                    after,
                    "remediation",
                    "medium",
                    "TLS 1.3 handshake capability gained",
                )
            return _change(
                field,
                before,
                after,
                "changed",
                "info",
                "TLS 1.3 probe turned positive after an inconclusive negative",
            )
    return _change(
        field,
        before,
        after,
        "changed",
        "info",
        f"handshake outcome changed for {label}",
    )


def _cert_compliance_change(before, after):
    field = "cert.compliance"
    old_rank = _CERT_COMPLIANCE_RANK.get(before)
    new_rank = _CERT_COMPLIANCE_RANK.get(after)
    if old_rank is not None and new_rank is not None:
        if new_rank < old_rank:
            return _change(
                field,
                before,
                after,
                "remediation",
                "medium",
                "certificate policy posture improved",
            )
        if new_rank > old_rank:
            return _change(
                field,
                before,
                after,
                "regression",
                "high",
                "certificate policy posture regressed",
            )
    return _change(
        field,
        before,
        after,
        "changed",
        "info",
        "certificate policy category changed",
    )


def _finding_rules(report):
    rules = {}
    for finding in report.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        rule = finding.get("rule")
        if isinstance(rule, str) and rule:
            rules[rule] = finding.get("severity") or "info"
    return rules


def _compare_findings(before, after):
    before_rules = _finding_rules(before)
    after_rules = _finding_rules(after)
    changes = []
    for rule in sorted(set(before_rules) | set(after_rules)):
        old = before_rules.get(rule)
        new = after_rules.get(rule)
        if old == new:
            continue
        field = f"findings.{rule}"
        if old is None and new in {"high", "medium"}:
            changes.append(_change(
                field,
                old,
                new,
                "regression",
                new,
                f"new {new} finding: {rule}",
            ))
        elif new is None and old in {"high", "medium"}:
            changes.append(_change(
                field,
                old,
                new,
                "remediation",
                old,
                f"resolved {old} finding: {rule}",
            ))
        else:
            changes.append(_change(
                field,
                old,
                new,
                "changed",
                "info",
                f"finding presence or severity changed: {rule}",
            ))
    return changes


def compare_snapshots(before: dict, after: dict) -> dict:
    before = validate_snapshot(before, "before")
    after = validate_snapshot(after, "after")
    if before["target"] != after["target"]:
        raise CompareError(
            f"target mismatch: {before['target']} != {after['target']}"
        )

    context = []
    for field in _CONTEXT_FIELDS:
        old = _context_value(_get_path(before, field))
        new = _context_value(_get_path(after, field))
        if old != new:
            context.append({
                "field": field,
                "before": old,
                "after": new,
            })

    changes = []
    before_groups = before.get("groups") or {}
    after_groups = after.get("groups") or {}
    before_group_results = before.get("group_results") or {}
    after_group_results = after.get("group_results") or {}
    for group in sorted(set(before_groups) | set(after_groups)):
        old = before_groups.get(group)
        new = after_groups.get(group)
        if old != new:
            changes.append(_group_change(
                group,
                old,
                new,
                before_group_results.get(group),
                after_group_results.get(group),
            ))

    before_protocols = before.get("protocols") or {}
    after_protocols = after.get("protocols") or {}
    for label in sorted(set(before_protocols) | set(after_protocols)):
        old_result = before_protocols.get(label) or {}
        new_result = after_protocols.get(label) or {}
        old = old_result.get("ok")
        new = new_result.get("ok")
        if old != new:
            changes.append(_protocol_change(
                label,
                old,
                new,
                old_result,
                new_result,
            ))

    old_compliance = _get_path(before, "cert.compliance")
    new_compliance = _get_path(after, "cert.compliance")
    if old_compliance != new_compliance:
        changes.append(_cert_compliance_change(old_compliance, new_compliance))

    for field in (
        "cert.fingerprint_sha256",
        "cert.public_key_sha256",
        "cert.cnsa_status",
    ):
        old = _get_path(before, field)
        new = _get_path(after, field)
        if old != new:
            changes.append(_change(
                field,
                old,
                new,
                "changed",
                "info",
                f"certificate evidence changed: {field}",
            ))

    changes.extend(_compare_findings(before, after))
    summary = {
        "regressions": sum(
            1 for item in changes if item["direction"] == "regression"
        ),
        "remediations": sum(
            1 for item in changes if item["direction"] == "remediation"
        ),
        "changes": len(changes),
        "context_differences": len(context),
    }
    return {
        "schema_version": COMPARE_SCHEMA_VERSION,
        "target": before["target"],
        "before_observed_at": before.get("observed_at"),
        "after_observed_at": after.get("observed_at"),
        "summary": summary,
        "context_differences": context,
        "changes": changes,
    }
