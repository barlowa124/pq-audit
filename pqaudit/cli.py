"""pqaudit command line."""

from __future__ import annotations

import argparse
import json
import sys

from . import cbom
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


def _split_hostport(target: str) -> tuple[str, int | None]:
    """Split host[:port], handling [v6]:port and bare IPv6."""
    if target.startswith("["):
        end = target.find("]")
        if end == -1:
            raise ValueError(f"unterminated IPv6 literal in {target!r}")
        host = target[1:end]
        rest = target[end + 1 :]
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:
                raise ValueError(f"bad port in {target!r}") from None
        if rest:
            raise ValueError(f"junk after IPv6 literal in {target!r}")
        return host, None
    if target.count(":") == 1:
        host, p = target.rsplit(":", 1)
        try:
            return host, int(p)
        except ValueError:
            raise ValueError(f"bad port in {target!r}") from None
    return target, None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pqaudit")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scan", help="audit a TLS endpoint")
    sp.add_argument("target", help="host or host:port")
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--no-probe", action="store_true")
    sp.add_argument("--json", metavar="FILE")

    sp = sub.add_parser("cert", help="inspect a certificate file")
    sp.add_argument("path")
    sp.add_argument("--json", metavar="FILE")

    sp = sub.add_parser(
        "inventory", help="CBOM-style crypto inventory of a directory"
    )
    sp.add_argument("root", help="directory to scan")
    sp.add_argument("--json", metavar="FILE")

    args = ap.parse_args(argv)

    if args.cmd == "cert":
        try:
            info = load_cert(args.path)
        except (CertError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        payload = {
            "subject": info.subject,
            "issuer": info.issuer,
            "san_dns": info.san_dns,
            "san_ips": info.san_ips,
            "days_left": info.days_left,
            "sig_algorithm": info.sig_algorithm,
            "key_algorithm": info.key_algorithm,
            "key_size": info.key_size,
            "self_signed": info.self_signed,
            "is_ca": info.is_ca,
            "findings": [
                {"rule": f.rule, "severity": f.severity, "message": f.message}
                for f in info.findings
            ],
        }
        if args.json:
            with open(args.json, "w") as fh:
                json.dump(payload, fh, indent=2)
        else:
            print(json.dumps(payload, indent=2))
        high = any(f.severity == "high" for f in info.findings)
        return 1 if high else 0

    if args.cmd == "inventory":
        rep = cbom.inventory(args.root)
        if args.json:
            cbom.write_cbom(rep, args.json)
        else:
            print(f"root: {rep.root}  files: {rep.files_scanned}  "
                  f"assets: {len(rep.assets)}")
            for a in rep.assets:
                kv = ", ".join(
                    f"{k}={v}" for k, v in list(a.properties.items())[:6]
                )
                print(f"  {a.kind:11} {a.path}  [{kv}]")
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

    try:
        host, inline_port = _split_hostport(args.target)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    port = args.port or inline_port or 443
    rep = scan_target(host, port, do_probe=not args.no_probe)
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(rep.to_dict(), fh, indent=2)
    else:
        _print_report(rep)
    return 1 if any(f["severity"] == "high" for f in rep.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
