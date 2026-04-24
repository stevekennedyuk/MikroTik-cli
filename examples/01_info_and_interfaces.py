"""
Example 1 - System info and interface listing.

Run:
    MIKROTIK_PASSWORD=yourpass python examples/01_info_and_interfaces.py 192.168.88.1 admin
"""
import os
import sys

from mikrotik_api import MikroTikAPI


def main(host: str, user: str, password: str) -> None:
    with MikroTikAPI(host, user, password) as api:
        print(f"== {api.get_identity()} ==")
        res = api.get_resource()
        print(f"  model : {res.get('board-name')}")
        print(f"  version: {res.get('version')}")
        print(f"  uptime : {res.get('uptime')}")

        print("\nInterfaces:")
        for iface in api.list_interfaces():
            status = "up" if iface.get("running") == "true" else "down"
            if iface.get("disabled") == "true":
                status = "disabled"
            print(f"  {iface.get('name','?'):<20} {iface.get('type','?'):<12} {status}")

        print("\nIP addresses:")
        for a in api.list_addresses():
            print(f"  {a.get('address','?'):<20} on {a.get('interface','?')}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("usage: 01_info_and_interfaces.py <host> <user>", file=sys.stderr)
        raise SystemExit(2)
    password = os.environ.get("MIKROTIK_PASSWORD", "")
    main(sys.argv[1], sys.argv[2], password)
