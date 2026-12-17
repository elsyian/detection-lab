import struct
import unittest

from labkit.dnsclient import DNSError, build_query, encode_name, parse_response


def make_response(txid: int, rcode: int, addresses: list[str]) -> bytes:
    query = build_query("cdn-sync.lab.internal", txid)
    flags = 0x8180 | rcode
    header = struct.pack("!HHHHHH", txid, flags, 1, len(addresses), 0, 0)
    body = query[12:]
    for addr in addresses:
        rdata = bytes(int(p) for p in addr.split("."))
        body += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + rdata
    return header + body


class DnsClientTests(unittest.TestCase):
    def test_encode_name(self) -> None:
        self.assertEqual(encode_name("a.bc"), b"\x01a\x02bc\x00")
        with self.assertRaises(ValueError):
            encode_name("a..b")

    def test_query_shape(self) -> None:
        q = build_query("example.lab", 0x1234)
        txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", q[:12])
        self.assertEqual((txid, flags, qd, an, ns, ar), (0x1234, 0x0100, 1, 0, 0, 0))
        self.assertTrue(q.endswith(b"\x00\x01\x00\x01"))

    def test_parse_a_records(self) -> None:
        ans = parse_response(make_response(7, 0, ["10.66.0.66", "10.66.0.67"]), 7)
        self.assertEqual(ans.rcode_name, "NOERROR")
        self.assertEqual(ans.addresses, ["10.66.0.66", "10.66.0.67"])
        self.assertFalse(ans.sinkholed)

    def test_sinkholed_and_nxdomain(self) -> None:
        self.assertTrue(parse_response(make_response(9, 0, ["0.0.0.0"]), 9).sinkholed)
        nx = parse_response(make_response(9, 3, []), 9)
        self.assertEqual(nx.rcode_name, "NXDOMAIN")
        self.assertEqual(nx.addresses, [])

    def test_rejects_mismatch_and_garbage(self) -> None:
        with self.assertRaises(DNSError):
            parse_response(make_response(1, 0, []), 2)
        with self.assertRaises(DNSError):
            parse_response(b"\x00\x01", 1)


if __name__ == "__main__":
    unittest.main()
