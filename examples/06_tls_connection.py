"""
Example 6 - Connecting over API-SSL (TLS).

MikroTik's API service listens in two flavours:
  /ip service  enable api       # port 8728, plaintext
  /ip service  enable api-ssl   # port 8729, TLS

This script shows the three ways to use the TLS port:

  1. Insecure   : skip all verification.         Easy. Unsafe on hostile networks.
  2. Pinned fp  : skip chain check but verify a
                  pre-shared leaf-cert fingerprint. Recommended for the
                  factory self-signed cert shipped on every RouterOS device.
  3. CA-verified: full chain check against a CA
                  bundle you supply. Use this when you've replaced the
                  router's cert with one signed by your internal PKI.

Run:
    MIKROTIK_PASSWORD=secret python examples/06_tls_connection.py 192.168.88.1 admin

Before pinning, discover the router's current fingerprint OUT-OF-BAND:
    python mikrotik_cli.py --host 192.168.88.1 fingerprint --colons
"""
import os
import ssl
import sys

from mikrotik_api import MikroTikAPI, fetch_server_fingerprint


EXPECTED_FINGERPRINT_SHA256 = os.environ.get("MIKROTIK_FINGERPRINT", "")
CAFILE = os.environ.get("MIKROTIK_CAFILE", "")


def mode_1_insecure(host: str, user: str, password: str) -> None:
    print(f"[1] Insecure TLS to {host} ...")
    with MikroTikAPI(host, user, password, use_ssl=True, verify_cert=False) as api:
        print("    identity:", api.get_identity())


def mode_2_pinned(host: str, user: str, password: str, fingerprint: str) -> None:
    print(f"[2] TLS with pinned SHA-256 fingerprint ({fingerprint[:16]}...) ...")
    with MikroTikAPI(
        host, user, password,
        use_ssl=True,
        verify_cert=False,              # chain check off: self-signed cert
        fingerprint=fingerprint,        # but we verify the exact leaf cert
        fingerprint_hash="sha256",
    ) as api:
        print("    identity:", api.get_identity())


def mode_3_cafile(host: str, user: str, password: str, cafile: str) -> None:
    print(f"[3] TLS verified against CA bundle {cafile!r} ...")
    with MikroTikAPI(
        host, user, password,
        use_ssl=True,
        cafile=cafile,                  # full chain check, hostname check on
    ) as api:
        print("    identity:", api.get_identity())


def main(host: str, user: str, password: str) -> None:
    # Demo mode 1 regardless.
    try:
        mode_1_insecure(host, user, password)
    except Exception as exc:  # noqa: BLE001
        print(f"    mode 1 failed: {exc}")

    # Discover the fingerprint fresh if the env var wasn't supplied. Note the
    # warning: this is only safe if you then verify it via WinBox/serial.
    fingerprint = EXPECTED_FINGERPRINT_SHA256
    if not fingerprint:
        print("\nDiscovering fingerprint (unsafe on hostile networks)...")
        fingerprint = fetch_server_fingerprint(host)
        print(f"    discovered: {fingerprint}")
        print("    -> verify this out-of-band before trusting it!\n")

    try:
        mode_2_pinned(host, user, password, fingerprint)
    except Exception as exc:  # noqa: BLE001
        print(f"    mode 2 failed: {exc}")

    if CAFILE:
        try:
            mode_3_cafile(host, user, password, CAFILE)
        except Exception as exc:  # noqa: BLE001
            print(f"    mode 3 failed: {exc}")
    else:
        print("\n[3] Skipped (set MIKROTIK_CAFILE=/path/to/ca.pem to enable).")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("usage: 06_tls_connection.py <host> <user>", file=sys.stderr)
        raise SystemExit(2)
    pw = os.environ.get("MIKROTIK_PASSWORD", "")
    main(sys.argv[1], sys.argv[2], pw)
