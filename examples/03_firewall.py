"""
Example 3 - Add a simple firewall rule that drops invalid connection-state
traffic on the input chain, then list all input-chain rules.

Run:
    MIKROTIK_PASSWORD=yourpass python examples/03_firewall.py 192.168.88.1 admin
"""
import os
import sys

from mikrotik_api import MikroTikAPI


def main(host: str, user: str, password: str) -> None:
    with MikroTikAPI(host, user, password) as api:
        new_id = api.add_firewall_filter(
            chain="input",
            action="drop",
            **{"connection-state": "invalid"},
            comment="drop invalid (added by example)",
        )
        print(f"added rule .id={new_id}")

        print("\nCurrent input-chain rules:")
        for rule in api.list_firewall_filter():
            if rule.get("chain") != "input":
                continue
            parts = [
                rule.get(".id", "?"),
                f"action={rule.get('action','')}",
                rule.get("comment", ""),
            ]
            print("  " + "  ".join(str(p) for p in parts if p))


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("usage: 03_firewall.py <host> <user>", file=sys.stderr)
        raise SystemExit(2)
    password = os.environ.get("MIKROTIK_PASSWORD", "")
    main(sys.argv[1], sys.argv[2], password)
