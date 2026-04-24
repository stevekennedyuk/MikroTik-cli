"""
Unit tests for the mikrotik_api protocol layer.

These exercise the wire format and the high-level client against a
socketpair-backed fake router running in a background thread, so no real
RouterOS device is needed.
"""
import hashlib
import os
import socket
import struct
import sys
import threading
import unittest

# Make the library importable when running the tests from any cwd.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import mikrotik_api as mt


# ---------------------------------------------------------------------------
# Length encoding / decoding
# ---------------------------------------------------------------------------
class LengthEncodingTests(unittest.TestCase):

    def test_round_trip_boundary_values(self):
        # Boundaries between encoding widths.
        for length in [
            0, 1, 0x7F,                     # 1-byte
            0x80, 0x3FFF,                   # 2-byte
            0x4000, 0x1FFFFF,               # 3-byte
            0x200000, 0x0FFFFFFF,           # 4-byte
            0x10000000, 0xFFFFFFFF,         # 5-byte
        ]:
            with self.subTest(length=length):
                encoded = mt.encode_length(length)
                # Decode by feeding through a fake socket.
                s1, s2 = socket.socketpair()
                try:
                    s1.sendall(encoded)
                    decoded = mt.read_length(s2)
                finally:
                    s1.close(); s2.close()
                self.assertEqual(decoded, length)

    def test_one_byte_values(self):
        self.assertEqual(mt.encode_length(0), b"\x00")
        self.assertEqual(mt.encode_length(5), b"\x05")
        self.assertEqual(mt.encode_length(0x7F), b"\x7F")

    def test_two_byte_values(self):
        # 0x80 -> 0x8080
        self.assertEqual(mt.encode_length(0x80), b"\x80\x80")
        self.assertEqual(mt.encode_length(0x3FFF), b"\xBF\xFF")

    def test_three_byte_values(self):
        self.assertEqual(mt.encode_length(0x4000), b"\xC0\x40\x00")
        self.assertEqual(mt.encode_length(0x1FFFFF), b"\xDF\xFF\xFF")

    def test_four_byte_values(self):
        self.assertEqual(mt.encode_length(0x200000), b"\xE0\x20\x00\x00")
        self.assertEqual(mt.encode_length(0x0FFFFFFF), b"\xEF\xFF\xFF\xFF")

    def test_five_byte_values(self):
        # 0xF0 marker, then 4-byte big-endian length.
        self.assertEqual(
            mt.encode_length(0x10000000),
            b"\xF0" + struct.pack(">I", 0x10000000),
        )
        self.assertEqual(
            mt.encode_length(0xFFFFFFFF),
            b"\xF0\xFF\xFF\xFF\xFF",
        )

    def test_negative_raises(self):
        with self.assertRaises(ValueError):
            mt.encode_length(-1)


# ---------------------------------------------------------------------------
# Word/sentence encoding
# ---------------------------------------------------------------------------
class WordEncodingTests(unittest.TestCase):

    def test_encode_word_ascii(self):
        # "/login" is 6 bytes, prefix 0x06
        self.assertEqual(mt.encode_word("/login"), b"\x06/login")

    def test_encode_word_unicode_bytes(self):
        # The library must encode as UTF-8 (length reflects byte count, not
        # character count).
        word = "=comment=café"  # 'é' -> 2 bytes in UTF-8
        encoded = mt.encode_word(word)
        # Length prefix must match the UTF-8 byte length
        self.assertEqual(encoded[0], len(word.encode("utf-8")))

    def test_encode_sentence_terminates_with_zero_word(self):
        data = mt.encode_sentence(["/login", "=name=admin"])
        self.assertTrue(data.endswith(b"\x00"))

    def test_encode_long_word_uses_wide_prefix(self):
        # Word of length 200 must use 2-byte prefix (0x80|0x00, 0xC8)
        word = "x" * 200
        encoded = mt.encode_word(word)
        self.assertEqual(encoded[:2], b"\x80\xC8")
        self.assertEqual(len(encoded), 2 + 200)


# ---------------------------------------------------------------------------
# Reply parsing
# ---------------------------------------------------------------------------
class ReplyParsingTests(unittest.TestCase):

    def test_parse_done_with_attributes(self):
        words = [b"!done", b"=ret=abc123", b".tag=7"]
        reply = mt._parse_sentence(words)
        self.assertEqual(reply.kind, "done")
        self.assertEqual(reply.attrs["ret"], "abc123")
        self.assertEqual(reply.api_attrs["tag"], "7")
        self.assertEqual(reply.tag, "7")

    def test_parse_re_record(self):
        words = [b"!re", b"=name=ether1", b"=type=ether", b".tag=1"]
        reply = mt._parse_sentence(words)
        self.assertEqual(reply.kind, "re")
        self.assertEqual(reply.attrs, {"name": "ether1", "type": "ether"})
        self.assertEqual(reply.tag, "1")

    def test_value_containing_equals_sign(self):
        # =k=v=extra is valid: the value is "v=extra".
        words = [b"!re", b"=note=a=b=c"]
        reply = mt._parse_sentence(words)
        self.assertEqual(reply.attrs["note"], "a=b=c")

    def test_trap_kind(self):
        words = [b"!trap", b"=message=cannot add", b"=category=0"]
        reply = mt._parse_sentence(words)
        self.assertEqual(reply.kind, "trap")
        self.assertEqual(reply.attrs["message"], "cannot add")


# ---------------------------------------------------------------------------
# Wire round-trip using a socketpair
# ---------------------------------------------------------------------------
class WireRoundTripTests(unittest.TestCase):

    def test_encoded_sentence_can_be_read_back(self):
        s1, s2 = socket.socketpair()
        try:
            s1.sendall(mt.encode_sentence(["!re", "=name=ether1", ".tag=42"]))
            words = mt.read_sentence(s2)
            decoded = [w.decode("utf-8") for w in words]
            self.assertEqual(decoded, ["!re", "=name=ether1", ".tag=42"])
        finally:
            s1.close(); s2.close()

    def test_huge_word_round_trip(self):
        # 500-byte payload exercises the 2-byte length prefix path.
        s1, s2 = socket.socketpair()
        try:
            payload = "x" * 500
            s1.sendall(mt.encode_sentence([f"=data={payload}"]))
            words = mt.read_sentence(s2)
            self.assertEqual(words[0][6:].decode(), payload)
        finally:
            s1.close(); s2.close()


# ---------------------------------------------------------------------------
# Fake router for end-to-end client tests
# ---------------------------------------------------------------------------
class FakeRouter:
    """A minimal server that serves one client and scripts a conversation.

    The 'script' is a list of ``(recv_predicate, send_words)`` pairs. The
    server reads one sentence, checks it with ``recv_predicate`` (a callable
    taking the list-of-strings sentence), and then sends ``send_words``
    (each a list representing a sentence).

    ``send_words`` can also be a list-of-sentences, in which case they are
    all sent as the response.
    """

    def __init__(self, script):
        self.script = script
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.errors = []

    def _run(self):
        try:
            client, _ = self.sock.accept()
            client.settimeout(5.0)
            with client:
                for step in self.script:
                    recv_pred, send = step
                    words = mt.read_sentence(client)
                    decoded = [w.decode("utf-8") for w in words]
                    try:
                        recv_pred(decoded)
                    except AssertionError as exc:
                        self.errors.append(f"recv assert: {exc} (got {decoded!r})")
                        return
                    # ``send`` may be a list of sentences or a single sentence.
                    if send and isinstance(send[0], list):
                        sentences = send
                    else:
                        sentences = [send]
                    for sentence in sentences:
                        client.sendall(mt.encode_sentence(sentence))
        except Exception as exc:  # noqa: BLE001
            self.errors.append(f"server: {exc!r}")
        finally:
            self.sock.close()

    def start(self):
        self.thread.start()
        return self

    def join(self):
        self.thread.join(timeout=5.0)


class ClientLoginTests(unittest.TestCase):

    def test_modern_login_sends_password_in_one_shot(self):
        def check_login(words):
            assert words[0] == "/login", words
            assert "=name=admin" in words, words
            assert "=password=secret" in words, words

        script = [
            (check_login, ["!done"]),
        ]
        router = FakeRouter(script).start()
        api = mt.MikroTikAPI("127.0.0.1", "admin", "secret", port=router.port)
        api.connect()
        api.login()
        api.close()
        router.join()
        self.assertEqual(router.errors, [])

    def test_legacy_md5_login_round_trip(self):
        challenge = b"\x01\x23\x45\x67\x89\xab\xcd\xef\x01\x23\x45\x67\x89\xab\xcd\xef"
        challenge_hex = challenge.hex()

        def check_initial(words):
            assert words[0] == "/login", words

        def check_response(words):
            assert words[0] == "/login", words
            # Recompute the expected MD5 the same way the library does.
            expected = hashlib.md5(b"\x00" + b"secret" + challenge).hexdigest()
            assert f"=response=00{expected}" in words, words

        script = [
            # First /login -> send !done with =ret=<challenge>
            (check_initial, ["!done", f"=ret={challenge_hex}"]),
            # Second /login with =response= -> !done
            (check_response, ["!done"]),
        ]
        router = FakeRouter(script).start()
        api = mt.MikroTikAPI("127.0.0.1", "admin", "secret", port=router.port)
        api.connect()
        api.login()
        api.close()
        router.join()
        self.assertEqual(router.errors, [])

    def test_login_trap_raises(self):
        script = [
            (lambda w: None, ["!trap", "=message=invalid user name or password"]),
        ]
        router = FakeRouter(script).start()
        api = mt.MikroTikAPI("127.0.0.1", "admin", "wrong", port=router.port)
        api.connect()
        with self.assertRaises(mt.LoginError):
            api.login()
        api.close()
        router.join()


class ClientTalkTests(unittest.TestCase):

    def test_talk_collects_multiple_re_records_then_done(self):
        def check_login(words):
            assert words[0] == "/login", words

        def check_print(words):
            assert words[0] == "/interface/print", words
            # .tag is always appended by talk()
            assert any(w.startswith(".tag=") for w in words), words

        script = [
            (check_login, ["!done"]),
            (check_print, [
                ["!re", "=name=ether1", "=type=ether", ".tag=1"],
                ["!re", "=name=ether2", "=type=ether", ".tag=1"],
                ["!done", ".tag=1"],
            ]),
        ]
        router = FakeRouter(script).start()
        with mt.MikroTikAPI("127.0.0.1", "admin", "secret", port=router.port) as api:
            records = list(api.query(["/interface/print"]))
        router.join()
        self.assertEqual(router.errors, [])
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].attrs["name"], "ether1")
        self.assertEqual(records[1].attrs["name"], "ether2")

    def test_talk_raises_on_trap_by_default(self):
        script = [
            (lambda w: None, ["!done"]),
            (lambda w: None, [
                ["!trap", "=message=no such item", ".tag=1"],
                ["!done", ".tag=1"],
            ]),
        ]
        router = FakeRouter(script).start()
        with mt.MikroTikAPI("127.0.0.1", "admin", "secret", port=router.port) as api:
            with self.assertRaises(mt.TrapError) as ctx:
                api.talk(["/ip/address/remove", "=.id=*999"])
            self.assertIn("no such item", str(ctx.exception))
        router.join()

    def test_add_ip_address_returns_id_from_done_ret(self):
        script = [
            (lambda w: None, ["!done"]),
            (lambda w: None, [
                ["!done", "=ret=*123", ".tag=1"],
            ]),
        ]
        router = FakeRouter(script).start()
        with mt.MikroTikAPI("127.0.0.1", "admin", "secret", port=router.port) as api:
            new_id = api.add_ip_address("10.0.0.1/24", "ether1")
        router.join()
        self.assertEqual(new_id, "*123")


if __name__ == "__main__":
    unittest.main()
