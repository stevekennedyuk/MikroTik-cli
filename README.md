# mikrotik-api

A small, dependency-free Python implementation of the MikroTik RouterOS
binary API. It speaks the wire protocol directly so you can script router
configuration from any machine that can reach the API port.

- Library: `mikrotik_api.py`
- CLI: `mikrotik_cli.py`
- Example scripts: `examples/`
- Tests: `tests/test_protocol.py`

References
----------
- MikroTik API docs: https://help.mikrotik.com/docs/spaces/ROS/pages/47579160/API
- Protocol walk-through: https://www.joekarlsson.com/blog/implementing-mikrotik-binary-api-protocol-in-python/

Requirements
------------
Python 3.8+. No third-party packages are required. API-SSL uses the standard
`ssl` module.

Quick start
-----------

Enable the API service on the router (from RouterOS CLI):

```
/ip service enable api           # port 8728 (plaintext)
/ip service enable api-ssl       # port 8729 (TLS) - recommended
```

Then from Python:

```python
from mikrotik_api import MikroTikAPI

with MikroTikAPI("192.168.88.1", "admin", "secret") as api:
    print(api.get_identity())
    for iface in api.list_interfaces():
        print(iface["name"], iface.get("running"))
```

Or from the shell:

```
MIKROTIK_PASSWORD=secret python mikrotik_cli.py --host 192.168.88.1 -u admin info
MIKROTIK_PASSWORD=secret python mikrotik_cli.py --host 192.168.88.1 -u admin --ssl --insecure interfaces
```

Protocol notes
--------------
Communication is a stream of "sentences". A sentence is a list of "words"
terminated by a zero-length word. Each word carries a variable-length prefix:

| First-byte pattern | Total bytes | Max length    |
| ------------------ | ----------- | ------------- |
| `0xxxxxxx`         | 1           | 127           |
| `10xxxxxx`         | 2           | 16 383        |
| `110xxxxx`         | 3           | 2 097 151     |
| `1110xxxx`         | 4           | 268 435 455   |
| `0xF0` + 4 bytes   | 5           | 4 294 967 295 |

Word categories:

- `/word` — command path (e.g. `/interface/print`, `/ip/address/add`)
- `=key=value` — attribute
- `?key=value` — query predicate (for `/print` filtering)
- `.tag=N` — correlation tag in replies
- `!done`, `!re`, `!trap`, `!fatal` — reply words

Login flow used by this library:

1. Send `/login =name=<u> =password=<p>` in one sentence (RouterOS 6.43+).
2. If the router replies `!done =ret=<hex>`, fall back to the legacy MD5
   challenge/response: `/login =name=<u> =response=00<md5(0x00 ∥ password ∥ challenge)>`.

Features
--------
- Pure-Python, stdlib-only binary protocol encoder/decoder.
- Modern (6.43+) and legacy MD5 login.
- API-SSL with `ssl.create_default_context()` (with `--insecure` escape for
  RouterOS-generated self-signed certs).
- Tagged talks so replies stay correlated.
- Helpers for identity, resources, interfaces, IP addresses, firewall filter,
  DHCP pool/server/network, and `/export`.
- `talk(...)` escape hatch for any command the router supports.
- A CLI with `info`, `interfaces`, `addresses`, `firewall`, `export`, `exec`,
  and an interactive `repl`.

CLI examples
------------

```
# System info
python mikrotik_cli.py --host 192.168.88.1 -u admin info

# List interfaces as JSON
python mikrotik_cli.py --host 192.168.88.1 -u admin interfaces --json

# Run an arbitrary API command with filtering
python mikrotik_cli.py --host 192.168.88.1 -u admin exec \
    /ip/address/print ?interface=ether1

# Backup /export output to a file
python mikrotik_cli.py --host 192.168.88.1 -u admin export -o router.rsc

# Interactive REPL
python mikrotik_cli.py --host 192.168.88.1 -u admin repl
```

Library cookbook
----------------

```python
from mikrotik_api import MikroTikAPI, TrapError

with MikroTikAPI("10.0.0.1", "admin", "secret", use_ssl=True, verify_cert=False) as api:
    # Read-only queries
    for rule in api.list_firewall_filter():
        print(rule.get(".id"), rule.get("chain"), rule.get("action"))

    # Add an address
    try:
        api.add_ip_address("10.10.0.1/24", "ether2", comment="uplink")
    except TrapError as exc:
        print("router said:", exc)

    # Arbitrary command
    replies = api.talk(["/system/routerboard/print"])
    for r in replies:
        if r.kind == "re":
            print(r.attrs)
```

Running tests
-------------

The tests exercise the wire format without a real router:

```
python -m unittest discover -s tests -v
```

TLS / API-SSL
-------------
Always prefer API-SSL (port 8729). The modern login sends the password in
cleartext inside the first sentence, so TLS is not optional on untrusted
networks. The library supports three verification modes:

```python
from mikrotik_api import MikroTikAPI, fetch_server_fingerprint

# 1. Insecure - no verification (convenient, but MITM-able)
with MikroTikAPI(host, user, pw, use_ssl=True, verify_cert=False) as api:
    ...

# 2. Pinned fingerprint - chain check OFF, leaf cert identity verified
#    (recommended for the factory self-signed cert every router ships with)
with MikroTikAPI(
    host, user, pw,
    use_ssl=True,
    verify_cert=False,
    fingerprint="AA:BB:CC:...:FF",   # colons/spaces are tolerated
    fingerprint_hash="sha256",
) as api:
    ...

# 3. Full chain verification against your own CA
with MikroTikAPI(host, user, pw, use_ssl=True, cafile="/etc/ssl/my-ca.pem") as api:
    ...
```

Discover a router's fingerprint out-of-band (then verify through WinBox or a
serial console before trusting it):

```
python mikrotik_cli.py --host 192.168.88.1 fingerprint --colons
```

The new flags work on every subcommand, e.g.:

```
python mikrotik_cli.py --host 192.168.88.1 -u admin \
    --ssl --insecure --fingerprint AA:BB:...:FF info
```

See `examples/06_tls_connection.py` for a runnable walk-through of all three
modes.

Other security tips
-------------------
- Create a dedicated RouterOS user with just the `api`, `read`, `write`, and
  `policy` permissions it needs (in a custom group).
- Restrict the API service by source address: `/ip service set api address=...`.

License
-------
Provided as an illustrative reference implementation; adapt freely.
