"""
Example 2 - Add an IP address to an interface and verify.

Run:
    MIKROTIK_PASSWORD=yourpass python examples/02_add_ip_address.py \\
        192.168.88.1 admin ether2 10.10.0.1/24
"""
import os
import sys

from mikrotik_api import MikroTikAPI, TrapError


def main(host: str, user: str, password: str, interface: str, address: str) -> None:
    with MikroTikAPI(host, user, password) as api:
        print(f"Adding {address} to {interface}...")
        try:
            new_id = api.add_ip_address(address, interface, comment="added by example")
            print(f"created .id={new_id}")
        except TrapError as exc:
            print(f"router refused the request: {exc}")
            return

        print("\nCurrent addresses:")
        for a in api.list_addresses():
            marker = " <-- new" if a.get(".id") == new_id else ""
            print(f"  {a.get('address','?'):<20} on {a.get('interface','?')}{marker}")

        # Uncomment to roll the change back:
        # api.remove_ip_address(new_id)
        # print(f"\nRemoved {new_id}.")


if __name__ == "__main__":
    if len(sys.argv) < 5:
        print("usage: 02_add_ip_address.py <host> <user> <interface> <address/cidr>",
              file=sys.stderr)
        raise SystemExit(2)
    password = os.environ.get("MIKROTIK_PASSWORD", "")
    main(sys.argv[1], sys.argv[2], password, sys.argv[3], sys.argv[4])
