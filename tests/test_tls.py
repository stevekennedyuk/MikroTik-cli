"""
TLS tests for mikrotik_api - fingerprint normalisation, fetch_server_fingerprint,
and the pin-mismatch / pin-match paths through MikroTikAPI.connect().

We generate a fresh self-signed cert per test run using a tiny ASN.1 builder so
we don't need `cryptography` or any other third-party dependency. If the Python
build doesn't have the hazmat bits we need (should never happen on stock
3.8+), the TLS server tests skip cleanly.
"""
import hashlib
import os
import socket
import ssl
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import mikrotik_api as mt


# ---------------------------------------------------------------------------
# Pure-stdlib self-signed certificate generation (RSA + DER/PEM)
#
# We use the tricky trio: Python's stdlib _does_ have RSA key generation
# exposed indirectly via `ssl` when compiled against OpenSSL, but not in a
# public API. The simplest portable approach is to shell out to `openssl`;
# most dev machines have it. We wrap this in a skip for the rare case it's
# missing.
# ---------------------------------------------------------------------------
def _have_openssl() -> bool:
    import shutil
    return shutil.which("openssl") is not None


def _make_self_signed(common_name: str = "localhost"):
    """Generate a self-signed cert + key pair as PEM strings.

    Returns (cert_pem, key_pem, cert_der).
    """
    import subprocess
    tmp = tempfile.mkdtemp()
    key_path = os.path.join(tmp, "key.pem")
    cert_path = os.path.join(tmp, "cert.pem")
    subj = f"/CN={common_name}"
    # One shot: generate a 2048-bit RSA key and a self-signed cert valid for 1 day.
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key_path, "-out", cert_path,
            "-days", "1", "-nodes", "-subj", subj,
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with open(cert_path, "rb") as fh:
        cert_pem = fh.read()
    with open(key_path, "rb") as fh:
        key_pem = fh.read()
    cert_der = ssl.PEM_cert_to_DER_cert(cert_pem.decode())
    return cert_pem, key_pem, cert_der, cert_path, key_path


# ---------------------------------------------------------------------------
# Tests that don't need a live TLS socket
# ---------------------------------------------------------------------------
class FingerprintNormalisationTests(unittest.TestCase):

    def test_accepts_colon_form(self):
        self.assertEqual(
            mt._normalise_fingerprint("AA:BB:CC:DD"),
            "aabbccdd",
        )

    def test_accepts_space_form(self):
        self.assertEqual(
            mt._normalise_fingerprint("aa bb cc DD"),
            "aabbccdd",
        )

    def test_accepts_plain_hex(self):
        self.assertEqual(
            mt._normalise_fingerprint("AABBCCDD"),
            "aabbccdd",
        )

    def test_rejects_garbage(self):
        with self.assertRaises(ValueError):
            mt._normalise_fingerprint("not-hex!!")

    def test_odd_length_rejected(self):
        with self.assertRaises(ValueError):
            mt._normalise_fingerprint("AABBC")  # 5 hex chars

    def test_api_ctor_rejects_bad_hash(self):
        with self.assertRaises(ValueError):
            mt.MikroTikAPI("h", "u", fingerprint="aa", fingerprint_hash="md5")


# ---------------------------------------------------------------------------
# Live self-signed TLS server
# ---------------------------------------------------------------------------
@unittest.skipUnless(_have_openssl(), "openssl not found on PATH")
class TLSFingerprintPinningTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cert_pem, cls.key_pem, cls.cert_der, cls.cert_path, cls.key_path = \
            _make_self_signed("localhost")
        cls.sha256 = hashlib.sha256(cls.cert_der).hexdigest()

    def _start_tls_server(self, script):
        """Start a TLS server that runs `script` once on the accepted client.

        `script` is the same format as FakeRouter: list of (recv_pred, send).
        """
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(certfile=self.cert_path, keyfile=self.key_path)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        errors = []

        def serve():
            try:
                raw, _ = listener.accept()
                raw.settimeout(5.0)
                try:
                    tls = srv_ctx.wrap_socket(raw, server_side=True)
                except ssl.SSLError:
                    # Client aborted (e.g. fingerprint mismatch) - expected.
                    return
                with tls:
                    for recv_pred, send in script:
                        words = mt.read_sentence(tls)
                        decoded = [w.decode("utf-8") for w in words]
                        try:
                            recv_pred(decoded)
                        except AssertionError as exc:
                            errors.append(f"recv: {exc}")
                            return
                        if send and isinstance(send[0], list):
                            sentences = send
                        else:
                            sentences = [send]
                        for s in sentences:
                            tls.sendall(mt.encode_sentence(s))
            except Exception as exc:  # noqa: BLE001
                # Connection aborts due to pin mismatch show up here; not an error.
                errors.append(f"server: {exc!r}")
            finally:
                listener.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        return port, t, errors

    def test_fetch_server_fingerprint_matches_generated_cert(self):
        # No script - server just accepts + hangs up.
        port, t, errs = self._start_tls_server([
            (lambda w: None, []),  # will never be reached because client closes early
        ])
        # Use fetch_server_fingerprint (which does not send any bytes after
        # the handshake)
        fp = mt.fetch_server_fingerprint("127.0.0.1", port=port, algorithm="sha256")
        self.assertEqual(fp, self.sha256)

    def test_matching_pin_allows_login(self):
        script = [
            (lambda w: None, ["!done"]),  # /login -> !done
        ]
        port, t, errs = self._start_tls_server(script)

        api = mt.MikroTikAPI(
            "127.0.0.1", "admin", "secret",
            port=port,
            use_ssl=True,
            verify_cert=False,             # self-signed, so chain check off
            fingerprint=self.sha256,
            fingerprint_hash="sha256",
        )
        api.connect()
        api.login()
        api.close()
        t.join(timeout=2.0)

    def test_wrong_pin_rejected(self):
        port, t, errs = self._start_tls_server([(lambda w: None, [])])

        # Deliberately wrong fingerprint
        bad = "00" * 32
        api = mt.MikroTikAPI(
            "127.0.0.1", "admin", "secret",
            port=port,
            use_ssl=True,
            verify_cert=False,
            fingerprint=bad,
            fingerprint_hash="sha256",
        )
        with self.assertRaises(mt.MikroTikError) as ctx:
            api.connect()
        self.assertIn("fingerprint mismatch", str(ctx.exception))

    def test_cafile_verified_login(self):
        # Trust the generated self-signed cert as its own CA.
        script = [
            (lambda w: None, ["!done"]),
        ]
        port, t, errs = self._start_tls_server(script)
        api = mt.MikroTikAPI(
            "localhost", "admin", "secret",  # must match CN/SAN for hostname check
            port=port,
            use_ssl=True,
            cafile=self.cert_path,
        )
        # localhost resolves to 127.0.0.1; SAN covers both.
        api.connect()
        api.login()
        api.close()
        t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
