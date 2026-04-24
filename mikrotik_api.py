"""
mikrotik_api.py
---------------
A pure-Python implementation of the MikroTik RouterOS API binary protocol.

Reference: https://help.mikrotik.com/docs/spaces/ROS/pages/47579160/API
Inspired by: https://www.joekarlsson.com/blog/implementing-mikrotik-binary-api-protocol-in-python/

Protocol summary
================
Communication with the router is a sequence of "sentences". A sentence is a
sequence of "words" terminated by a zero-length word. Each word is preceded by
its length encoded in a variable-length prefix:

  length <= 0x7F           : 1 byte  : len
  length <= 0x3FFF         : 2 bytes : (len | 0x8000)       big-endian
  length <= 0x1FFFFF       : 3 bytes : (len | 0xC00000)     big-endian
  length <= 0xFFFFFFF      : 4 bytes : (len | 0xE0000000)   big-endian
  length <= 0xFFFFFFFF     : 5 bytes : 0xF0 followed by 4-byte big-endian length

Word categories:
  /word       Command    (e.g. /login, /interface/print)
  =k=v        Attribute  (e.g. =name=ether1)
  .tag=xxx    API tag    (for multiplexing/tracking responses)
  ?k=v        Query      (e.g. ?name=ether1)
  !done       Reply - terminal success
  !re         Reply - single record in a multi-record result
  !trap       Reply - non-fatal error
  !fatal      Reply - fatal error; connection will be closed

Authentication:
  RouterOS 6.43+ : send /login =name=<u> =password=<p> in a single sentence.
  Older RouterOS : /login -> get !done =ret=<challenge-hex>
                   -> /login =name=<u> =response=00<md5hex>
                      where md5hex = md5(0x00 || password || challenge_bytes)
"""
from __future__ import annotations

import hashlib
import logging
import select
import socket
import ssl
import struct
from dataclasses import dataclass, field
from typing import Iterable, Iterator, List, Optional, Tuple, Union

log = logging.getLogger("mikrotik_api")

DEFAULT_API_PORT = 8728
DEFAULT_API_SSL_PORT = 8729


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
class MikroTikError(Exception):
    """Base exception for all MikroTik API errors."""


class TrapError(MikroTikError):
    """Raised when the router returns a !trap reply (non-fatal)."""

    def __init__(self, message: str, category: Optional[str] = None):
        super().__init__(message)
        self.message = message
        self.category = category

    def __str__(self) -> str:
        if self.category is not None:
            return f"[category={self.category}] {self.message}"
        return self.message


class FatalError(MikroTikError):
    """Raised when the router returns a !fatal reply; connection is closed."""


class ProtocolError(MikroTikError):
    """Raised for malformed data on the wire."""


class LoginError(MikroTikError):
    """Raised when authentication fails."""


# ---------------------------------------------------------------------------
# TLS helpers
# ---------------------------------------------------------------------------
def _normalise_fingerprint(fp: str) -> str:
    """Strip separators/whitespace and lowercase a hex fingerprint.

    Accepts the common forms people copy-paste from browsers / RouterOS:
        "AA:BB:CC:..."   "aa bb cc ..."   "aabbcc..."
    """
    cleaned = "".join(ch for ch in fp if ch not in ": \t\n\r-")
    cleaned = cleaned.lower()
    # Must be pure hex and even-length.
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"invalid fingerprint {fp!r}: {exc}") from exc
    return cleaned


def fetch_server_fingerprint(
    host: str,
    port: int = DEFAULT_API_SSL_PORT,
    algorithm: str = "sha256",
    timeout: float = 5.0,
) -> str:
    """Open a TLS connection *without verification* and return the leaf-cert
    fingerprint as a lowercase hex string.

    Use this once, out-of-band, to discover a router's fingerprint so you can
    pin it on subsequent connections. Do NOT treat the returned value as
    trusted unless you verify it through a side channel (e.g. WinBox or a
    serial console).
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if der is None:
        raise MikroTikError("peer returned no certificate")
    return hashlib.new(algorithm, der).hexdigest().lower()


# ---------------------------------------------------------------------------
# Low-level word encoding / decoding
# ---------------------------------------------------------------------------
def encode_length(length: int) -> bytes:
    """Encode a word length using MikroTik's variable-length prefix."""
    if length < 0:
        raise ValueError("length must be non-negative")
    if length < 0x80:
        return bytes([length])
    if length < 0x4000:
        return struct.pack(">H", length | 0x8000)
    if length < 0x200000:
        # 3-byte big-endian. We construct manually because struct has no 24-bit type.
        value = length | 0xC00000
        return bytes([(value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF])
    if length < 0x10000000:
        return struct.pack(">I", length | 0xE0000000)
    if length < 0x100000000:
        return b"\xF0" + struct.pack(">I", length)
    raise ValueError(f"word length {length} exceeds maximum of 2**32-1")


def _read_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from sock, or raise ConnectionError."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf.extend(chunk)
    return bytes(buf)


def read_length(sock: socket.socket) -> int:
    """Read and decode a word-length prefix from sock."""
    first = _read_exact(sock, 1)[0]
    if first & 0x80 == 0:
        return first
    if first & 0xC0 == 0x80:
        # 2-byte form: 10xxxxxx xxxxxxxx
        second = _read_exact(sock, 1)[0]
        return ((first & 0x3F) << 8) | second
    if first & 0xE0 == 0xC0:
        # 3-byte form: 110xxxxx xxxxxxxx xxxxxxxx
        rest = _read_exact(sock, 2)
        return ((first & 0x1F) << 16) | (rest[0] << 8) | rest[1]
    if first & 0xF0 == 0xE0:
        # 4-byte form: 1110xxxx ...
        rest = _read_exact(sock, 3)
        return ((first & 0x0F) << 24) | (rest[0] << 16) | (rest[1] << 8) | rest[2]
    if first == 0xF0:
        # 5-byte form: 0xF0 + 4-byte big-endian length
        rest = _read_exact(sock, 4)
        return struct.unpack(">I", rest)[0]
    raise ProtocolError(f"invalid length prefix byte 0x{first:02X}")


def encode_word(word: Union[str, bytes]) -> bytes:
    """Encode a single word for transmission (length-prefix + content)."""
    if isinstance(word, str):
        data = word.encode("utf-8")
    else:
        data = bytes(word)
    return encode_length(len(data)) + data


def encode_sentence(words: Iterable[Union[str, bytes]]) -> bytes:
    """Encode a complete sentence: all words + terminating zero-length word."""
    out = bytearray()
    for w in words:
        out.extend(encode_word(w))
    out.append(0x00)  # zero-length word terminator
    return bytes(out)


def read_word(sock: socket.socket) -> Optional[bytes]:
    """Read one word from sock; return None if the word was the zero terminator."""
    length = read_length(sock)
    if length == 0:
        return None
    return _read_exact(sock, length)


def read_sentence(sock: socket.socket) -> List[bytes]:
    """Read words until a zero-length terminator; return the list of raw words."""
    words: List[bytes] = []
    while True:
        w = read_word(sock)
        if w is None:
            return words
        words.append(w)


# ---------------------------------------------------------------------------
# Reply parsing
# ---------------------------------------------------------------------------
@dataclass
class Reply:
    """One parsed sentence coming back from the router.

    ``kind`` is the leading word after '!' (``done``, ``re``, ``trap``, ``fatal``).
    ``attrs`` is a dict of ``=key=value`` attributes.
    ``api_attrs`` is a dict of ``.key=value`` attributes (e.g. ``.tag``).
    ``raw`` is the original list of decoded strings for debugging.
    """

    kind: str
    attrs: dict = field(default_factory=dict)
    api_attrs: dict = field(default_factory=dict)
    raw: List[str] = field(default_factory=list)

    @property
    def tag(self) -> Optional[str]:
        return self.api_attrs.get("tag")


def _parse_sentence(words: List[bytes]) -> Reply:
    if not words:
        # An empty sentence shouldn't happen between replies; treat as fatal.
        return Reply(kind="empty")
    raw = [w.decode("utf-8", errors="replace") for w in words]
    head = raw[0]
    if head.startswith("!"):
        kind = head[1:]
    else:
        kind = head  # unexpected but keep going
    reply = Reply(kind=kind, raw=raw)
    for w in raw[1:]:
        if w.startswith("="):
            # =key=value (value may itself contain '=')
            body = w[1:]
            if "=" in body:
                k, v = body.split("=", 1)
            else:
                k, v = body, ""
            reply.attrs[k] = v
        elif w.startswith("."):
            body = w[1:]
            if "=" in body:
                k, v = body.split("=", 1)
            else:
                k, v = body, ""
            reply.api_attrs[k] = v
        else:
            # Anything else we stash under a numeric key to preserve order
            reply.attrs.setdefault("_extra", []).append(w)  # type: ignore[arg-type]
    return reply


# ---------------------------------------------------------------------------
# High-level client
# ---------------------------------------------------------------------------
class MikroTikAPI:
    """Synchronous client for the RouterOS binary API.

    Example:
        with MikroTikAPI("10.0.0.1", "admin", "secret") as api:
            for iface in api.talk(["/interface/print"]):
                print(iface.attrs.get("name"))
    """

    def __init__(
        self,
        host: str,
        username: str,
        password: str = "",
        port: Optional[int] = None,
        use_ssl: bool = False,
        ssl_context: Optional[ssl.SSLContext] = None,
        timeout: float = 10.0,
        verify_cert: bool = True,
        cafile: Optional[str] = None,
        fingerprint: Optional[str] = None,
        fingerprint_hash: str = "sha256",
    ) -> None:
        """Create an API client.

        TLS options (all ignored unless ``use_ssl`` is True):

        * ``ssl_context``  – fully custom ``ssl.SSLContext``; overrides all
          other TLS options.
        * ``verify_cert``  – default True. Set False to disable hostname and
          chain verification entirely (acceptable only if you pair it with
          ``fingerprint``, otherwise you have no defence against MITM).
        * ``cafile``       – path to a PEM CA bundle to trust, for routers
          whose API-SSL cert is signed by your own internal CA.
        * ``fingerprint``  – hex digest of the server leaf certificate
          (DER-encoded) in ``fingerprint_hash``. Verified *after* the TLS
          handshake. This is the recommended way to authenticate a MikroTik
          that uses its factory self-signed cert: disable chain verification
          (set ``verify_cert=False``) and pin the fingerprint here. Colons
          and whitespace in the hex are tolerated.
        * ``fingerprint_hash`` – ``sha256`` (default) or ``sha1``.
        """
        self.host = host
        self.username = username
        self.password = password
        self.port = port or (DEFAULT_API_SSL_PORT if use_ssl else DEFAULT_API_PORT)
        self.use_ssl = use_ssl
        self.timeout = timeout
        self.verify_cert = verify_cert
        self.cafile = cafile
        self.fingerprint = _normalise_fingerprint(fingerprint) if fingerprint else None
        self.fingerprint_hash = fingerprint_hash.lower()
        if self.fingerprint_hash not in ("sha256", "sha1"):
            raise ValueError("fingerprint_hash must be 'sha256' or 'sha1'")
        self._ssl_context = ssl_context
        self._sock: Optional[socket.socket] = None
        self._tag_counter = 0

    # -- context manager ---------------------------------------------------
    def __enter__(self) -> "MikroTikAPI":
        self.connect()
        self.login()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    # -- connection lifecycle ---------------------------------------------
    def connect(self) -> None:
        log.debug("connecting to %s:%d (ssl=%s)", self.host, self.port, self.use_ssl)
        raw_sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.use_ssl:
            ctx = self._ssl_context
            if ctx is None:
                if self.cafile:
                    ctx = ssl.create_default_context(cafile=self.cafile)
                else:
                    ctx = ssl.create_default_context()
                if not self.verify_cert:
                    # Disabling verification is only sensible when paired with
                    # a pinned fingerprint; otherwise callers are opting into
                    # an unauthenticated TLS tunnel.
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
            # Modern RouterOS API-SSL defaults to TLS 1.2+. We keep whatever
            # create_default_context() chose (secure defaults) unless the
            # caller supplied their own context.
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)

            # Pinned-fingerprint verification (after handshake).
            if self.fingerprint:
                der = tls_sock.getpeercert(binary_form=True)
                if der is None:
                    tls_sock.close()
                    raise MikroTikError(
                        "peer did not present a certificate; cannot pin fingerprint"
                    )
                digest = hashlib.new(self.fingerprint_hash, der).hexdigest().lower()
                if digest != self.fingerprint:
                    tls_sock.close()
                    raise MikroTikError(
                        f"certificate {self.fingerprint_hash} fingerprint mismatch: "
                        f"expected {self.fingerprint}, got {digest}"
                    )
                log.info("server cert %s fingerprint matches pin",
                         self.fingerprint_hash)

            raw_sock = tls_sock
        self._sock = raw_sock

    def close(self) -> None:
        if self._sock is not None:
            try:
                # Best-effort /quit so the router can clean up promptly
                try:
                    self._send_sentence(["/quit"])
                except OSError:
                    pass
                self._sock.close()
            finally:
                self._sock = None

    # -- low-level send / recv --------------------------------------------
    def _require_sock(self) -> socket.socket:
        if self._sock is None:
            raise MikroTikError("not connected; call connect() first")
        return self._sock

    def _send_sentence(self, words: Iterable[Union[str, bytes]]) -> None:
        sock = self._require_sock()
        data = encode_sentence(words)
        if log.isEnabledFor(logging.DEBUG):
            log.debug(">>> %s", [w if isinstance(w, str) else w.decode("utf-8", "replace")
                                  for w in words])
        sock.sendall(data)

    def _read_reply(self) -> Reply:
        sock = self._require_sock()
        words = read_sentence(sock)
        reply = _parse_sentence(words)
        if log.isEnabledFor(logging.DEBUG):
            log.debug("<<< %s", reply.raw)
        return reply

    # -- login -------------------------------------------------------------
    def login(self) -> None:
        """Authenticate using the RouterOS 6.43+ flow with MD5 fallback.

        The modern flow sends the password in cleartext (over TLS if using
        API-SSL) and the router responds with !done. Older RouterOS answers
        the initial /login with a challenge in =ret=; we then MD5-hash and
        retry with =response=.
        """
        # Step 1: try the post-6.43 login in one shot.
        self._send_sentence([
            "/login",
            f"=name={self.username}",
            f"=password={self.password}",
        ])
        reply = self._read_reply()

        if reply.kind == "done" and "ret" not in reply.attrs:
            log.info("logged in (post-6.43 flow) as %s", self.username)
            return

        if reply.kind == "done" and "ret" in reply.attrs:
            # Legacy challenge-response path.
            challenge_hex = reply.attrs["ret"]
            challenge = bytes.fromhex(challenge_hex)
            md5 = hashlib.md5()
            md5.update(b"\x00")
            md5.update(self.password.encode("utf-8"))
            md5.update(challenge)
            response_hex = md5.hexdigest()
            self._send_sentence([
                "/login",
                f"=name={self.username}",
                f"=response=00{response_hex}",
            ])
            reply2 = self._read_reply()
            if reply2.kind == "done":
                log.info("logged in (legacy MD5 flow) as %s", self.username)
                return
            if reply2.kind == "trap":
                raise LoginError(reply2.attrs.get("message", "login failed"))
            raise LoginError(f"unexpected reply during login: {reply2.raw}")

        if reply.kind == "trap":
            raise LoginError(reply.attrs.get("message", "login failed"))
        if reply.kind == "fatal":
            raise FatalError(reply.attrs.get("_extra", ["fatal"])[0])
        raise LoginError(f"unexpected reply during login: {reply.raw}")

    # -- high-level talk ---------------------------------------------------
    def _next_tag(self) -> str:
        self._tag_counter += 1
        return str(self._tag_counter)

    def talk(
        self,
        words: List[str],
        tag: Optional[str] = None,
        raise_on_trap: bool = True,
    ) -> List[Reply]:
        """Send a command and collect all replies until !done / !fatal.

        Returns the list of !re records (plus the terminating !done). If the
        router returns !trap and ``raise_on_trap`` is True, a TrapError is
        raised *after* all replies are consumed.
        """
        tag = tag or self._next_tag()
        sentence = list(words) + [f".tag={tag}"]
        self._send_sentence(sentence)
        return self._collect_replies(tag, raise_on_trap=raise_on_trap)

    def _collect_replies(self, tag: str, raise_on_trap: bool) -> List[Reply]:
        replies: List[Reply] = []
        trap: Optional[TrapError] = None
        while True:
            reply = self._read_reply()
            # Only consider replies for our tag. If the server returns an
            # untagged reply (shouldn't in tagged mode, but be safe) include it.
            if reply.tag and reply.tag != tag:
                # Shouldn't happen for single-threaded clients; drop it.
                log.debug("ignoring reply with foreign tag %s", reply.tag)
                continue
            if reply.kind == "fatal":
                msg = reply.raw[1] if len(reply.raw) > 1 else "fatal"
                raise FatalError(msg)
            replies.append(reply)
            if reply.kind == "trap":
                trap = TrapError(
                    reply.attrs.get("message", "trap"),
                    category=reply.attrs.get("category"),
                )
            if reply.kind == "done":
                break
        if trap and raise_on_trap:
            raise trap
        return replies

    # -- convenience: iterate only the !re records ------------------------
    def query(self, words: List[str]) -> Iterator[Reply]:
        """Yield only the !re records from a /print-style command."""
        for r in self.talk(words):
            if r.kind == "re":
                yield r

    # -- convenience helpers ---------------------------------------------
    def get_identity(self) -> str:
        """Return the router's /system identity name."""
        for r in self.query(["/system/identity/print"]):
            return r.attrs.get("name", "")
        return ""

    def get_resource(self) -> dict:
        """Return the /system resource dict (version, uptime, board, etc.)."""
        for r in self.query(["/system/resource/print"]):
            return dict(r.attrs)
        return {}

    def list_interfaces(self) -> List[dict]:
        return [dict(r.attrs) for r in self.query(["/interface/print"])]

    def list_addresses(self) -> List[dict]:
        return [dict(r.attrs) for r in self.query(["/ip/address/print"])]

    def add_ip_address(self, address: str, interface: str, comment: str = "") -> str:
        """Add an IP address to an interface. Returns the new item's ID."""
        cmd = ["/ip/address/add", f"=address={address}", f"=interface={interface}"]
        if comment:
            cmd.append(f"=comment={comment}")
        replies = self.talk(cmd)
        for r in replies:
            if r.kind == "done" and "ret" in r.attrs:
                return r.attrs["ret"]
        return ""

    def remove_ip_address(self, item_id: str) -> None:
        self.talk(["/ip/address/remove", f"=.id={item_id}"])

    def add_firewall_filter(self, **params: str) -> str:
        """Add a filter rule. Pass kwargs like chain='input', action='accept', ..."""
        cmd = ["/ip/firewall/filter/add"] + [f"={k}={v}" for k, v in params.items()]
        replies = self.talk(cmd)
        for r in replies:
            if r.kind == "done" and "ret" in r.attrs:
                return r.attrs["ret"]
        return ""

    def list_firewall_filter(self) -> List[dict]:
        return [dict(r.attrs) for r in self.query(["/ip/firewall/filter/print"])]

    def add_dhcp_server(self, name: str, interface: str, address_pool: str,
                        lease_time: str = "1h", disabled: bool = False) -> str:
        cmd = [
            "/ip/dhcp-server/add",
            f"=name={name}",
            f"=interface={interface}",
            f"=address-pool={address_pool}",
            f"=lease-time={lease_time}",
            f"=disabled={'yes' if disabled else 'no'}",
        ]
        replies = self.talk(cmd)
        for r in replies:
            if r.kind == "done" and "ret" in r.attrs:
                return r.attrs["ret"]
        return ""

    def add_dhcp_pool(self, name: str, ranges: str) -> str:
        """Create an IP pool. ``ranges`` is e.g. '192.168.88.10-192.168.88.254'."""
        cmd = ["/ip/pool/add", f"=name={name}", f"=ranges={ranges}"]
        replies = self.talk(cmd)
        for r in replies:
            if r.kind == "done" and "ret" in r.attrs:
                return r.attrs["ret"]
        return ""

    def add_dhcp_network(self, address: str, gateway: str,
                         dns_server: str = "") -> str:
        cmd = [
            "/ip/dhcp-server/network/add",
            f"=address={address}",
            f"=gateway={gateway}",
        ]
        if dns_server:
            cmd.append(f"=dns-server={dns_server}")
        replies = self.talk(cmd)
        for r in replies:
            if r.kind == "done" and "ret" in r.attrs:
                return r.attrs["ret"]
        return ""

    def export_config(self) -> str:
        """Return the router's plain-text configuration (/export)."""
        # /export on the API returns each line as an !re with =ret=<line>
        lines = []
        for r in self.query(["/export"]):
            if "ret" in r.attrs:
                lines.append(r.attrs["ret"])
        return "\n".join(lines)
