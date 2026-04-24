"""
Example 5 - Pull /export config and save it to a text file.

Run:
    MIKROTIK_PASSWORD=yourpass python examples/05_backup_config.py 192.168.88.1 admin
"""
import datetime
import os
import sys

from mikrotik_api import MikroTikAPI


def main(host: str, user: str, password: str) -> None:
    with MikroTikAPI(host, user, password) as api:
        text = api.export_config()
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    out = f"{host}-{stamp}.rsc"
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"wrote {out} ({len(text)} bytes, {text.count(chr(10))+1} lines)")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("usage: 05_backup_config.py <host> <user>", file=sys.stderr)
        raise SystemExit(2)
    password = os.environ.get("MIKROTIK_PASSWORD", "")
    main(sys.argv[1], sys.argv[2], password)
