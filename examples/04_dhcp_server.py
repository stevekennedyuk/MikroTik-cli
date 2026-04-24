"""
Example 4 - Stand up a DHCP server on an interface.

This creates:
  * /ip/pool  add name=lan-pool ranges=192.168.99.10-192.168.99.254
  * /ip/dhcp-server  add  name=lan-dhcp interface=ether2 address-pool=lan-pool
  * /ip/dhcp-server/network  add  address=192.168.99.0/24 gateway=192.168.99.1

Run:
    MIKROTIK_PASSWORD=yourpass python examples/04_dhcp_server.py 192.168.88.1 admin ether2
"""
import os
import sys

from mikrotik_api import MikroTikAPI, TrapError


def main(host: str, user: str, password: str, interface: str) -> None:
    with MikroTikAPI(host, user, password) as api:
        try:
            pool_id = api.add_dhcp_pool("lan-pool", "192.168.99.10-192.168.99.254")
            print(f"pool created .id={pool_id}")

            srv_id = api.add_dhcp_server(
                name="lan-dhcp",
                interface=interface,
                address_pool="lan-pool",
                lease_time="1h",
                disabled=False,
            )
            print(f"dhcp-server created .id={srv_id} on {interface}")

            net_id = api.add_dhcp_network(
                address="192.168.99.0/24",
                gateway="192.168.99.1",
                dns_server="1.1.1.1,8.8.8.8",
            )
            print(f"dhcp-server/network created .id={net_id}")

        except TrapError as exc:
            print(f"router refused the request: {exc}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("usage: 04_dhcp_server.py <host> <user> <interface>", file=sys.stderr)
        raise SystemExit(2)
    password = os.environ.get("MIKROTIK_PASSWORD", "")
    main(sys.argv[1], sys.argv[2], password, sys.argv[3])
