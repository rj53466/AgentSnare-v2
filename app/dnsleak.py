"""L3 DNS-leak canary (#5): a per-session hostname planted in the /.env bait, plus a tiny
authoritative-only UDP responder for that zone (stdlib, no dnslib).

A lookup of that name proves the visitor read /.env and tried to reach a host named only there,
and the querying resolver's IP often reveals the real network behind a VPN/proxy.
Internet lookups only arrive once the zone is delegated here (NS record -> this host, UDP 53 open).
Never recursive: names outside the zone get REFUSED, so it can't be used as an open resolver.
"""
import asyncio
import hashlib
import hmac
import re
import socket
import struct

LABEL = re.compile(r"db-([a-f0-9]{32})([a-f0-9]{8})")


def _mac(sid, secret):
    return hmac.new(secret.encode(), f"dns-{sid}".encode(), hashlib.sha256).hexdigest()[:8]


def host_for(sid, secret, domain):
    return f"db-{sid}{_mac(sid, secret)}.{domain.strip('.').lower()}"


def in_zone(qname, domain):
    q, d = qname.rstrip(".").lower(), domain.strip(".").lower()
    return bool(d) and (q == d or q.endswith("." + d))


def sid_from_host(qname, secret, domain):
    """sid for a planted hostname, None for anything else (forged MACs included)."""
    if not in_zone(qname, domain):
        return None
    q, d = qname.rstrip(".").lower(), domain.strip(".").lower()
    m = LABEL.fullmatch(q[:-len(d) - 1].split(".")[-1]) if len(q) > len(d) else None
    if m and hmac.compare_digest(m.group(2), _mac(m.group(1), secret)):
        return m.group(1)
    return None


def parse_query(data):
    """(id, flags, qname, qtype, question_bytes) or None for anything malformed."""
    if len(data) < 12:
        return None
    qid, flags, qd = struct.unpack(">HHH", data[:6])
    if flags & 0x8000 or qd != 1:  # a response, or not exactly one question
        return None
    labels, i = [], 12
    while True:
        if i >= len(data) or len(labels) > 127:
            return None
        n = data[i]
        i += 1
        if n == 0:
            break
        if n > 63 or i + n > len(data):  # also rejects compression pointers (0xC0..)
            return None
        labels.append(data[i:i + n].decode("ascii", "replace"))
        i += n
    if i + 4 > len(data):
        return None
    qtype = struct.unpack(">H", data[i:i + 2])[0]
    return qid, flags, ".".join(labels), qtype, data[12:i + 4]


def build_reply(query, answer_ip, zone_ok):
    qid, flags, _, qtype, question = query
    rd = flags & 0x0100
    if not zone_ok:
        return struct.pack(">HHHHHH", qid, 0x8000 | rd | 5, 1, 0, 0, 0) + question  # REFUSED
    ans = b""
    if qtype in (1, 255):  # A / ANY -> one A record (60 s TTL)
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(answer_ip)
    return struct.pack(">HHHHHH", qid, 0x8400 | rd, 1, 1 if ans else 0, 0, 0) + question + ans  # QR+AA


class _Responder(asyncio.DatagramProtocol):
    def __init__(self, domain, answer_ip, on_query):
        self.domain, self.answer_ip, self.on_query = domain, answer_ip, on_query

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        q = parse_query(data)
        if not q:
            return
        ok = in_zone(q[2], self.domain)
        self.transport.sendto(build_reply(q, self.answer_ip, ok), addr)
        if ok:
            try:
                self.on_query(q[2], addr[0])
            except Exception:
                pass  # a logging failure must never kill the responder


async def serve(domain, host, port, answer_ip, on_query):
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _Responder(domain, answer_ip, on_query), local_addr=(host, port))
    return transport


def make_query(qname, qtype=1, qid=0x1234):
    """Client-side query bytes (tests / manual checks)."""
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.rstrip(".").split(".")) + b"\0"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", qtype, 1)


if __name__ == "__main__":
    sid, sec, zone = "a" * 32, "s" * 32, "leak.test"
    h = host_for(sid, sec, zone)
    assert sid_from_host(h, sec, zone) == sid and sid_from_host(h.upper() + ".", sec, zone) == sid
    assert sid_from_host(h.replace("db-a", "db-b"), sec, zone) is None  # forged MAC
    assert sid_from_host("www." + h, sec, zone) == sid  # subdomain of the planted name still proves it
    assert sid_from_host("evil.com", sec, zone) is None and sid_from_host(zone, sec, zone) is None
    q = parse_query(make_query(h))
    assert q[2] == h and q[3] == 1
    r = build_reply(q, "127.0.0.1", True)
    assert r[:2] == b"\x12\x34" and r[3] & 0xF == 0 and r[-4:] == socket.inet_aton("127.0.0.1")
    assert build_reply(parse_query(make_query("evil.com")), "127.0.0.1", False)[3] & 0xF == 5  # REFUSED
    assert parse_query(b"\0" * 5) is None and parse_query(make_query(h)[:20]) is None
    print("dnsleak ok")
