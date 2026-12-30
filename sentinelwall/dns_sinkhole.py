"""Local DNS sinkhole — the Pi-hole model shrunk onto one machine.

The agent runs a DNS resolver on 127.0.0.1. On the real Mac install the
active network service is pointed at it (via networksetup, admin once).
Queries for blocked domains (threat feeds + per-device policy) get
0.0.0.0 / NXDOMAIN-style answers; everything else is forwarded to the
configured upstream resolver. Every query is logged for the console.

Known bypass (stated in the console, build plan §2.3): apps using
hard-coded DNS-over-HTTPS can skip the local resolver. Partial mitigation
(pf-blocking known public DoH endpoints) is labeled partial.

Implemented on the Python standard library only — a minimal DNS wire
parser, no third-party packages.
"""

from __future__ import annotations

import socket
import struct
import threading
import time

from .feeds import Blocklist

QTYPE_A = 1
QTYPE_AAAA = 28


def parse_query(data: bytes) -> tuple[int, str, int] | None:
    """Parse a DNS query packet → (txid, qname, qtype) or None."""
    if len(data) < 12:
        return None
    txid, flags, qdcount = struct.unpack(">HHH", data[:6])
    if qdcount < 1:
        return None
    offset = 12
    labels = []
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length > 63:
            # Not a plain label: a compression pointer (0xC0…) or
            # garbage. Queries never legitimately carry pointers;
            # bail out instead of misreading the packet (DEC-09).
            return None
        if offset + length > len(data):
            return None
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    if offset + 4 > len(data):
        return None
    qtype = struct.unpack(">H", data[offset:offset + 2])[0]
    return txid, ".".join(labels), qtype


def build_sinkhole_response(query: bytes, qtype: int) -> bytes:
    """Answer a blocked query: A → 0.0.0.0, anything else → NOERROR/empty
    (NODATA), which stops the lookup without breaking resolver logic."""
    txid = query[:2]
    flags = b"\x81\x80"  # QR=1, RA=1, RCODE=0
    question = query[12:]
    if qtype == QTYPE_A:
        counts = struct.pack(">HHHH", 1, 1, 0, 0)
        answer = (
            b"\xc0\x0c"                       # name pointer to question
            + struct.pack(">HHIH", QTYPE_A, 1, 60, 4)
            + socket.inet_aton("0.0.0.0")
        )
        return txid + flags + counts + question + answer
    counts = struct.pack(">HHHH", 1, 0, 0, 0)
    return txid + flags + counts + question


class SinkholeServer:
    """Threaded UDP DNS sinkhole. The verdict function is injectable so
    tests can run the server on an ephemeral port without root/network."""

    def __init__(self, blocklist: Blocklist, upstream: str = "1.1.1.1",
                 port: int = 53535, on_query=None, forward: bool = True):
        self.blocklist = blocklist
        self.upstream = upstream
        self.port = port
        self.on_query = on_query or (lambda domain, verdict, source: None)
        self.forward = forward
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._running = False

    def handle_packet(self, data: bytes, upstream_send=None) -> bytes | None:
        """Pure-ish request handler (unit-testable without sockets)."""
        parsed = parse_query(data)
        if parsed is None:
            return None
        _, qname, qtype = parsed
        blocked, source = self.blocklist.is_blocked(qname)
        if blocked:
            self.on_query(qname, "blocked", source or "feed")
            return build_sinkhole_response(data, qtype)
        self.on_query(qname, "allowed", "")
        if not self.forward:
            return build_sinkhole_response(data, qtype)
        if upstream_send is not None:
            return upstream_send(data)
        return self._forward_upstream(data)

    def _forward_upstream(self, data: bytes) -> bytes | None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                up.settimeout(3.0)
                up.sendto(data, (self.upstream, 53))
                resp, _ = up.recvfrom(4096)
                return resp
        except OSError:
            return None

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", self.port))
        self._sock.settimeout(0.5)
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while self._running:
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            resp = self.handle_packet(data)
            if resp is not None:
                try:
                    self._sock.sendto(resp, addr)
                except OSError:
                    pass

    def stop(self) -> None:
        self._running = False
        if self._sock:
            self._sock.close()
        if self._thread:
            self._thread.join(timeout=2)


def make_query(domain: str, qtype: int = QTYPE_A, txid: int = 0x1234) -> bytes:
    """Build a raw DNS query packet (used by tests and the self-check)."""
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(part)]) + part.encode() for part in domain.split(".")
    ) + b"\x00"
    return header + qname + struct.pack(">HH", qtype, 1)
