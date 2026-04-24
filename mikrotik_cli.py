#!/usr/bin/env python3
"""
mikrotik_cli.py
---------------
Command-line front-end for the mikrotik_api library.

Examples:

  # Show router identity and resources:
  python mikrotik_cli.py --host 192.168.88.1 -u admin info

  # List interfaces (over API-SSL, skipping cert verification):
  python mikrotik_cli.py --host 192.168.88.1 -u admin --ssl --insecure interfaces

  # Run an arbitrary command (words separated by spaces, =k=v for attributes):
  python mikrotik_cli.py --host 192.168.88.1 -u admin exec \\
      /ip/address/print ?interface=ether1

  # Interactive REPL:
  python mikrotik_cli.py --host 192.168.88.1 -u admin repl

The password is taken from the MIKROTIK_PASSWORD environment variable if set,
otherwise the CLI prompts for it.
"""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import shlex
import sys
from typing import List

from mikrotik_api import (
    MikroTikAPI,
    TrapError,
    FatalError,
    LoginError,
    MikroTikError,
    fetch_server_fingerprint,
    DEFAULT_API_SSL_PORT,
)


def _resolve_password(args: argparse.Namespace) -> str:
    if args.password is not None:
        return args.password
    env = os.environ.get("MIKROTIK_PASSWORD")
    if env is not None:
        return env
    try:
        return getpass.getpass(f"Password for {args.user}@{args.host}: ")
    except (EOFError, KeyboardInterrupt):
        print("", file=sys.stderr)
        sys.exit(130)


def _print_table(rows: List[dict], columns: List[str]) -> None:
    if not rows:
        print("(no results)")
        return
    # Fall back to showing all keys if the caller passed none
    if not columns:
        columns = sorted({k for row in rows for k in row.keys()})
    widths = {c: len(c) for c in columns}
    for row in rows:
        for c in columns:
            widths[c] = max(widths[c], len(str(row.get(c, ""))))
    header = "  ".join(c.ljust(widths[c]) for c in columns)
    print(header)
    print("  ".join("-" * widths[c] for c in columns))
    for row in rows:
        print("  ".join(str(row.get(c, "")).ljust(widths[c]) for c in columns))


def cmd_info(api: MikroTikAPI, args: argparse.Namespace) -> int:
    print(f"Identity: {api.get_identity()}")
    res = api.get_resource()
    for key in ("board-name", "version", "uptime", "cpu", "total-memory", "free-memory"):
        if key in res:
            print(f"{key:>16}: {res[key]}")
    return 0


def cmd_interfaces(api: MikroTikAPI, args: argparse.Namespace) -> int:
    rows = api.list_interfaces()
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    _print_table(rows, ["name", "type", "mac-address", "running", "disabled", "comment"])
    return 0


def cmd_addresses(api: MikroTikAPI, args: argparse.Namespace) -> int:
    rows = api.list_addresses()
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    _print_table(rows, [".id", "address", "network", "interface", "disabled"])
    return 0


def cmd_firewall(api: MikroTikAPI, args: argparse.Namespace) -> int:
    rows = api.list_firewall_filter()
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    _print_table(rows, [".id", "chain", "action", "src-address", "dst-address",
                        "protocol", "dst-port", "comment"])
    return 0


def cmd_export(api: MikroTikAPI, args: argparse.Namespace) -> int:
    text = api.export_config()
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {args.out} ({len(text)} bytes)", file=sys.stderr)
    else:
        print(text)
    return 0


def cmd_exec(api: MikroTikAPI, args: argparse.Namespace) -> int:
    words = args.words
    if not words:
        print("error: exec requires at least one word", file=sys.stderr)
        return 2
    replies = api.talk(words, raise_on_trap=False)
    if args.json:
        print(json.dumps(
            [{"kind": r.kind, "attrs": r.attrs, "api_attrs": r.api_attrs} for r in replies],
            indent=2,
        ))
        return 0
    any_trap = False
    for r in replies:
        if r.kind == "re":
            for k, v in r.attrs.items():
                print(f"  {k}={v}")
            print()
        elif r.kind == "trap":
            any_trap = True
            print(f"!trap: {r.attrs.get('message', '')}", file=sys.stderr)
        elif r.kind == "done":
            if r.attrs:
                print("!done: " + " ".join(f"{k}={v}" for k, v in r.attrs.items()))
            else:
                print("!done")
    return 1 if any_trap else 0


def cmd_repl(api: MikroTikAPI, args: argparse.Namespace) -> int:
    """Interactive REPL - enter an API sentence per line, 'exit' to quit."""
    print("MikroTik API REPL. Enter a command line (e.g. '/interface/print').")
    print("Use shell-style quoting for attributes: =comment='my note'.  'exit' to quit.")
    while True:
        try:
            line = input("api> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("exit", "quit"):
            break
        try:
            words = shlex.split(line)
        except ValueError as exc:
            print(f"parse error: {exc}")
            continue
        try:
            replies = api.talk(words, raise_on_trap=False)
        except MikroTikError as exc:
            print(f"error: {exc}")
            continue
        for r in replies:
            tag = f" (kind=!{r.kind})"
            if r.kind == "re":
                print(f"!re{tag[len(' (kind=!re'):]}")
                for k, v in r.attrs.items():
                    print(f"    {k}={v}")
            elif r.kind == "trap":
                print(f"!trap: {r.attrs.get('message','')}")
            elif r.kind == "done":
                extras = " ".join(f"{k}={v}" for k, v in r.attrs.items())
                print(f"!done {extras}".rstrip())
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="CLI for the MikroTik RouterOS binary API."
    )
    p.add_argument("--host", required=True, help="router host or IP")
    p.add_argument("-u", "--user", default="admin", help="username (default: admin)")
    p.add_argument("-p", "--password", default=None,
                   help="password (default: $MIKROTIK_PASSWORD or prompt)")
    p.add_argument("--port", type=int, default=None, help="override API port")
    p.add_argument("--ssl", action="store_true", help="use API-SSL (TLS) on port 8729")
    p.add_argument("--insecure", action="store_true",
                   help="with --ssl, skip certificate chain/hostname verification "
                        "(pair with --fingerprint for safe self-signed support)")
    p.add_argument("--cafile", default=None,
                   help="with --ssl, PEM CA bundle to trust for the server cert")
    p.add_argument("--fingerprint", default=None,
                   help="with --ssl, pin the server leaf-cert fingerprint (hex; "
                        "colons/spaces allowed). Combine with --insecure for "
                        "self-signed certs.")
    p.add_argument("--fingerprint-hash", choices=("sha256", "sha1"), default="sha256",
                   help="hash for --fingerprint (default sha256)")
    p.add_argument("--timeout", type=float, default=10.0, help="socket timeout (seconds)")
    p.add_argument("-v", "--verbose", action="count", default=0,
                   help="-v for INFO, -vv for DEBUG (shows wire frames)")

    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("info", help="show router identity and resources")

    ifaces = sub.add_parser("interfaces", help="list interfaces")
    ifaces.add_argument("--json", action="store_true")

    addrs = sub.add_parser("addresses", help="list IP addresses")
    addrs.add_argument("--json", action="store_true")

    fw = sub.add_parser("firewall", help="list /ip firewall filter rules")
    fw.add_argument("--json", action="store_true")

    exp = sub.add_parser("export", help="dump /export config")
    exp.add_argument("-o", "--out", default=None, help="write to file instead of stdout")

    ex = sub.add_parser("exec", help="run an arbitrary API command")
    ex.add_argument("--json", action="store_true")
    ex.add_argument("words", nargs=argparse.REMAINDER,
                    help="words making up the API sentence")

    sub.add_parser("repl", help="start an interactive REPL")

    fp = sub.add_parser(
        "fingerprint",
        help="print the API-SSL server cert fingerprint (for pinning). "
             "Does NOT log in; does NOT verify the cert.",
    )
    fp.add_argument("--hash", choices=("sha256", "sha1"), default="sha256",
                    help="hash algorithm (default sha256)")
    fp.add_argument("--colons", action="store_true",
                    help="print as AA:BB:CC:... instead of raw hex")

    return p


def cmd_fingerprint(args: argparse.Namespace) -> int:
    """Connect with verification disabled and print the server cert fingerprint."""
    port = args.port or DEFAULT_API_SSL_PORT
    digest = fetch_server_fingerprint(
        args.host, port=port, algorithm=args.hash, timeout=args.timeout
    )
    if args.colons:
        digest = ":".join(digest[i:i+2] for i in range(0, len(digest), 2)).upper()
    print(digest)
    print(f"# {args.hash} fingerprint of {args.host}:{port} leaf certificate",
          file=sys.stderr)
    print("# IMPORTANT: verify this value through a trusted side channel "
          "(WinBox, serial, OOB) before pinning it.", file=sys.stderr)
    return 0


DISPATCH = {
    "info": cmd_info,
    "interfaces": cmd_interfaces,
    "addresses": cmd_addresses,
    "firewall": cmd_firewall,
    "export": cmd_export,
    "exec": cmd_exec,
    "repl": cmd_repl,
}


def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    level = logging.WARNING
    if args.verbose == 1:
        level = logging.INFO
    elif args.verbose >= 2:
        level = logging.DEBUG
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")

    # 'fingerprint' is the one subcommand that doesn't log in to the router.
    if args.command == "fingerprint":
        try:
            return cmd_fingerprint(args)
        except (OSError, MikroTikError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

    password = _resolve_password(args)

    try:
        with MikroTikAPI(
            host=args.host,
            username=args.user,
            password=password,
            port=args.port,
            use_ssl=args.ssl,
            verify_cert=not args.insecure,
            cafile=args.cafile,
            fingerprint=args.fingerprint,
            fingerprint_hash=args.fingerprint_hash,
            timeout=args.timeout,
        ) as api:
            fn = DISPATCH[args.command]
            return fn(api, args)
    except LoginError as exc:
        print(f"login failed: {exc}", file=sys.stderr)
        return 3
    except FatalError as exc:
        print(f"fatal: {exc}", file=sys.stderr)
        return 4
    except TrapError as exc:
        print(f"trap: {exc}", file=sys.stderr)
        return 5
    except (OSError, MikroTikError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
