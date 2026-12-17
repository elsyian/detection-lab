"""A minimal DNS stub resolver (A records over UDP).

The victim talks to the lab's sinkhole directly instead of going through
Docker's embedded resolver, so every lookup is a real packet from the victim's
IP to the sinkhole that Zeek can see and the sinkhole can attribute.
"""

from __future__ import annotations

import random
import socket
import struct
from dataclasses import dataclass, field

QTYPE_A = 1
QCLASS_IN = 1
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class DNSError(Exception):
    """Raised for malformed or mismatched responses."""


@dataclass
class DnsAnswer:
    """The parts of a response the lab cares about."""

    rcode: int
    addresses: list[str] = field(default_factory=list)

    @property
    def rcode_name(self) -> str:
        return RCODE_NAMES.get(self.rcode, str(self.rcode))

    @property
    def sinkholed(self) -> bool:
        """True if the sinkhole answered with a null address (its "blocked" reply)."""
        return any(a in ("0.0.0.0", "::") for a in self.addresses)


def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if label else b""
        if not raw or len(raw) > 63:
            raise ValueError(f"bad DNS label in {name!r}")
        out += bytes([len(raw)]) + raw
    return bytes(out) + b"\x00"


def build_query(name: str, txid: int, qtype: int = QTYPE_A) -> bytes:
    """A standard recursive query for one name."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack("!HH", qtype, QCLASS_IN)


def _skip_name(packet: bytes, offset: int) -> int:
    while True:
        if offset >= len(packet):
            raise DNSError("name runs past end of packet")
        length = packet[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # compression pointer: two bytes, name ends here
            return offset + 2
        offset += 1 + length


def parse_response(packet: bytes, txid: int) -> DnsAnswer:
    """Extract the rcode and any A-record addresses from a response."""
    if len(packet) < 12:
        raise DNSError("response shorter than a DNS header")
    rid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    if rid != txid & 0xFFFF:
        raise DNSError("transaction id mismatch")
    if not flags & 0x8000:
        raise DNSError("not a response")
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(packet, offset) + 4
    answer = DnsAnswer(rcode=flags & 0x000F)
    for _ in range(ancount):
        offset = _skip_name(packet, offset)
        if offset + 10 > len(packet):
            raise DNSError("truncated resource record")
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == QTYPE_A and rdlength == 4:
            answer.addresses.append(socket.inet_ntoa(rdata))
    return answer


def resolve(name: str, server: str, port: int = 53, timeout: float = 2.0,
            rng: random.Random | None = None) -> DnsAnswer:
    """Send one A query to ``server`` and return the parsed answer."""
    txid = (rng or random.Random()).randrange(0, 0x10000)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(build_query(name, txid), (server, port))
        data, _ = sock.recvfrom(4096)
    return parse_response(data, txid)
