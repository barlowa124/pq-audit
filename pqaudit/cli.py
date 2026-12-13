"""pqaudit command line."""

from __future__ import annotations

import argparse
import json
import sys

from . import cbom
from . import compare
from . import pki
from . import policy
from .cert import CertError, inspect_cert, load_cert
from .scan import scan_cert_pem, scan_target


def _print_report(rep) -> None:
    print(f"target: {rep.target}")
    if rep.cert:
        c = rep.cert
        print(
            f"cert: {c['key_algorithm']} {c['key_size']}bit "
            f"sig={c['sig_algorithm']} days_left={c['days_left']}"
        )
        print(f"  subject: {c['subject'][:100]}")
        for san in (c["san_dns"] or [])[:5]:
            print(f"  san: {san}")
    if rep.groups:
        ok = [g for g, v in rep.groups.items() if v]
        print(f"groups ok: {', '.join(ok) or '(none)'}")
    if rep.protocols:
        for label, res in rep.protocols.items():
            state = "ok" if res.ok else "fail"
            print(
                f"  {label}: {state} {res.protocol} {res.cipher} {res.group}"
            )
    sev_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    for f in sorted(
        rep.findings, key=lambda x: sev_order.get(x["severity"], 9)
    ):
        print(f"  [{f['severity']:6}] {f['rule']:24} {f['message']}")
    for e in rep.errors:
        print(f"  [error ] {e}", file=sys.stderr)


def _print_compare(result) -> None:
    print(f"target: {result['target']}")
    summary = result["summary"]
    print(
        f"summary: regressions={summary['regressions']} "
        f"remediations={summary['remediations']} "
        f"changes={summary['changes']} "
        f"context={summary['context_differences']}"
    )
    for item in result["changes"]:
        before = json.dumps(item["before"], sort_keys=True)
        after = json.dumps(item["after"], sort_keys=True)
        print(
            f"  [{item['direction']:11}] {item['field']}: "
            f"{before} -> {after}  {item['message']}"
        )
    for item in result["context_differences"]:
        before = json.dumps(item["before"], sort_keys=True)
        after = json.dumps(item["after"], sort_keys=True)
        print(f"  [context    ] {item['field']}: {before} -> {after}")


def _write_json_file(path: str, payload, lines: bool = False) -> bool:
    try:
        with open(path, "w") as fh:
            if lines:
                for row in payload:
                    fh.write(json.dumps(row, separators=(",", ":")) + "\n")
            else:
                json.dump(payload, fh, indent=2)
    except OSError as exc:
        print(f"error: cannot write {path}: {exc}", file=sys.stderr)
        return False
    return True


def _validate_host_port(host: str, port: int | None, target: str) -> None:
    if not host or not host.strip():
        raise ValueError(f"empty host in {target!r}")
    if host.startswith("-"):
        raise ValueError(f"host must not start with '-' in {target!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in host):
        raise ValueError(f"control character in host in {target!r}")
    if any(ch.isspace() for ch in host):
        raise ValueError(f"whitespace in host in {target!r}")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"port out of range in {target!r}")


def _split_hostport(target: str) -> tuple[str, int | None]:
    """Split host[:port], handling [v6]:port and bare IPv6."""
    if not target:
        raise ValueError("empty target")
    if target.startswith("["):
        end = target.find("]")
        if end == -1:
            raise ValueError(f"unterminated IPv6 literal in {target!r}")
        host = target[1:end]
        rest = target[end + 1 :]
        if rest.startswith(":"):
            try:
                port = int(rest[1:])
            except ValueError:
                raise ValueError(f"bad port in {target!r}") from None
            _validate_host_port(host, port, target)
            return host, port
        if rest:
            raise ValueError(f"junk after IPv6 literal in {target!r}")
        _validate_host_port(host, None, target)
        return host, None
    if target.count(":") == 1:
        host, p = target.rsplit(":", 1)
        try:
            port = int(p)
        except ValueError:
            raise ValueError(f"bad port in {target!r}") from None
        _validate_host_port(host, port, target)
        return host, port
    _validate_host_port(target, None, target)
    return target, None


def _read_watchlist(path: str) -> list[str]:
    targets: list[str] = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            try:
                _split_hostport(value)
            except ValueError as exc:
                raise ValueError(f"{path}:{lineno}: {exc}") from exc
            targets.append(value)
    if not targets:
        raise ValueError(f"no scan targets in {path}")
    return targets


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pqaudit")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scan", help="audit TLS endpoints")
    sp.add_argument("target", nargs="?", help="host or host:port")
    sp.add_argument(
        "--watchlist",
        metavar="FILE",
        help="file of host or host:port targets, one per line",
    )
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--no-probe", action="store_true")
    sp.add_argument("--json", metavar="FILE")

    sp = sub.add_parser("cert", help="inspect a certificate file")
    sp.add_argument("path")
    sp.add_argument("--json", metavar="FILE")

    sp = sub.add_parser("compare", help="compare two scan JSON snapshots")
    sp.add_argument("before", help="earlier scan JSON report")
    sp.add_argument("after", help="later scan JSON report")
    sp.add_argument("--json", metavar="FILE")

    sp = sub.add_parser(
        "inventory", help="CBOM-style crypto inventory of a directory"
    )
    sp.add_argument("root", help="directory to scan")
    sp.add_argument("--json", metavar="FILE")

    sp = sub.add_parser(
        "chain", help="validate a certificate chain against trust roots"
    )
    sp.add_argument(
        "bundle",
        help="PEM file: first certificate is the leaf, rest are "
        "presented intermediates",
    )
    sp.add_argument(
        "--root",
        action="append",
        default=[],
        metavar="FILE",
        help="PEM file of trust anchors (repeatable)",
    )
    sp.add_argument(
        "--ca-dir",
        action="append",
        default=[],
        metavar="DIR",
        help="directory of CA certificates (repeatable)",
    )
    sp.add_argument(
        "--no-system-roots",
        action="store_true",
        help="do not load the certifi root bundle",
    )
    sp.add_argument(
        "--name",
        default=None,
        help="expected server DNS name or IP literal (default: first SAN)",
    )
    sp.add_argument(
        "--client", action="store_true", help="validate as client auth"
    )
    sp.add_argument("--json", metavar="FILE")

    args = ap.parse_args(argv)

    if args.cmd == "compare":
        try:
            before = compare.load_scan_report(args.before)
            after = compare.load_scan_report(args.after)
            result = compare.compare_snapshots(before, after)
        except compare.CompareError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            if not _write_json_file(args.json, result):
                return 2
        else:
            _print_compare(result)
        return 1 if result["summary"]["regressions"] else 0

    if args.cmd == "cert":
        try:
            info = load_cert(args.path)
        except (CertError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        verdict = policy.classify(info.key_algorithm, info.key_size)
        payload = {
            "subject": info.subject,
            "issuer": info.issuer,
            "fingerprint_sha256": info.fingerprint_sha256,
            "public_key_sha256": info.public_key_sha256,
            "san_dns": info.san_dns,
            "san_ips": info.san_ips,
            "days_left": info.days_left,
            "sig_algorithm": info.sig_algorithm,
            "key_algorithm": info.key_algorithm,
            "key_size": info.key_size,
            "self_signed": info.self_signed,
            "is_ca": info.is_ca,
            "compliance": verdict.category,
            "cnsa_status": verdict.cnsa_status,
            "key_usage": info.key_usage,
            "extended_key_usage": info.extended_key_usage,
            "name_constraints": info.name_constraints,
            "pqc_signature": info.pqc_signature,
            "pqc_key": info.pqc_key,
            "findings": [
                {"rule": f.rule, "severity": f.severity, "message": f.message}
                for f in info.findings
            ],
        }
        if args.json:
            if not _write_json_file(args.json, payload):
                return 2
        else:
            print(json.dumps(payload, indent=2))
        high = any(f.severity == "high" for f in info.findings)
        return 1 if high else 0

    if args.cmd == "inventory":
        from pathlib import Path as _Path

        if not _Path(args.root).is_dir():
            print(f"error: not a directory: {args.root}", file=sys.stderr)
            return 2
        rep = cbom.inventory(args.root)
        if args.json:
            try:
                cbom.write_cbom(rep, args.json)
            except OSError as exc:
                print(f"error: cannot write {args.json}: {exc}", file=sys.stderr)
                return 2
        else:
            print(f"root: {rep.root}  files: {rep.files_scanned}  "
                  f"assets: {len(rep.assets)}")
            for a in rep.assets:
                props = sorted(
                    a.properties.items(),
                    key=lambda kv: kv[0] != "compliance",
                )
                kv = ", ".join(f"{k}={v}" for k, v in props[:6])
                print(f"  {a.kind:11} {a.path}  [{kv}]")
            if rep.compliance:
                c = rep.compliance
                print(
                    f"compliance: pqc={c.get('pqc', 0)} "
                    f"acceptable={c.get('acceptable', 0)} "
                    f"flagged={c.get('flagged', 0)} "
                    f"deprecated={c.get('deprecated', 0)} "
                    f"unknown={c.get('unknown', 0)}"
                )
            sev_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
            for f in sorted(
                rep.findings, key=lambda x: sev_order.get(x["severity"], 9)
            ):
                loc = f" ({f['path']})" if f.get("path") else ""
                print(f"  [{f['severity']:6}] {f['rule']:28} "
                      f"{f['message']}{loc}")
            for e in rep.errors:
                print(f"  [error ] {e}", file=sys.stderr)
        high = any(f["severity"] == "high" for f in rep.findings)
        return 1 if high else 0

    if args.cmd == "chain":
        try:
            certs = pki.load_cert_file(args.bundle)
            roots = pki.collect_roots(
                args.root, args.ca_dir, not args.no_system_roots
            )
            res = pki.verify_chain(
                certs[0],
                certs[1:],
                roots,
                name=args.name,
                for_client=args.client,
            )
        except (pki.ChainError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        payload = {
            "subject": res.subject,
            "ok": res.ok,
            "depth": res.depth,
            "chain": res.chain,
            "leaf_fingerprint_sha256": res.leaf_fingerprint_sha256,
            "leaf_public_key_sha256": res.leaf_public_key_sha256,
            "chain_fingerprints_sha256": res.chain_fingerprints_sha256,
            "chain_public_key_sha256": res.chain_public_key_sha256,
            "error": res.error,
        }
        if args.json:
            if not _write_json_file(args.json, payload):
                return 2
        else:
            print(json.dumps(payload, indent=2))
        return 0 if res.ok else 1

    if args.target and args.watchlist:
        print("error: pass either a target or --watchlist, not both", file=sys.stderr)
        return 2
    if not args.target and not args.watchlist:
        print("error: scan requires a target or --watchlist", file=sys.stderr)
        return 2
    if args.port is not None and not 1 <= args.port <= 65535:
        print("error: --port must be between 1 and 65535", file=sys.stderr)
        return 2
    try:
        raw_targets = (
            [args.target]
            if args.target
            else _read_watchlist(args.watchlist)
        )
        parsed = [_split_hostport(target) for target in raw_targets]
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    reports = []
    for raw_target, (host, inline_port) in zip(raw_targets, parsed):
        port = args.port or inline_port or 443
        reports.append(
            scan_target(
                host,
                port,
                do_probe=not args.no_probe,
                input_target=raw_target,
            )
        )
    if args.json:
        if args.watchlist:
            if not _write_json_file(
                args.json, [rep.to_dict() for rep in reports], lines=True
            ):
                return 2
        elif not _write_json_file(args.json, reports[0].to_dict()):
            return 2
    else:
        for index, rep in enumerate(reports):
            if index:
                print()
            _print_report(rep)
    return 1 if any(
        f["severity"] == "high" for rep in reports for f in rep.findings
    ) else 0


if __name__ == "__main__":
    raise SystemExit(main())
