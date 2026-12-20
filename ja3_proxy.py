"""Standalone TLS-terminating reverse proxy that computes JA3 from the raw
ClientHello, then forwards decrypted HTTP with X-JA3/X-JA3-Grease injected.

WIRED into run.ps1 by default (AGENTSNARE_JA3_PROXY=1): it is the public
TLS listener on 4001, forwarding to Orbital on 4002, which forwards to the
honeypot on 8000. This is the first hop for every external client.

Run standalone (e.g. for manual Track B testing against a different backend):
    python ja3_proxy.py

Env:
    JA3_PROXY_PORT     TLS listen port (default 8443)
    JA3_PROXY_BACKEND  plain-http backend base URL (default http://127.0.0.1:8000)
    JA3_PROXY_CERT     cert PEM (default certs/cert.pem)
    JA3_PROXY_KEY      key PEM (default certs/key.pem)
    JA3_PROXY_PROXY_PROTOCOL_FROM  comma-separated CIDRs of the load balancer(s) allowed to send a PROXY
                       protocol v2 header first (e.g. 10.0.0.0/8). From those peers the header's source IP
                       becomes the client IP; from anyone else a PROXY header is never parsed. Default: off.

The backend (honeypot, directly or via Orbital) must set:
    $env:AGENTSNARE_CLIENT_IP_HEADER = "X-Forwarded-For"
    $env:AGENTSNARE_TRUSTED_JA3 = "1"

so app/main.py's guarded() (the x-ja3/x-ssl-ja3 check, ~line 256-259) trusts
the header this proxy injects, only from the loopback peer.

ponytail: ThreadingTCPServer, one thread per connection, no connection pooling
to the backend -- fine at honeypot volume, add pooling if this ever fronts real traffic.
"""
import hashlib
import ipaddress
import os
import socket
import socketserver
import ssl
import struct
import sys
from threading import BoundedSemaphore

GREASE = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}


def parse_client_hello(data: bytes) -> dict | None:
    """Parse a TLS record containing a ClientHello. Returns None if `data` isn't
    a recognizable ClientHello, else a dict with the JA3 MD5 hex plus structural
    traits (grease, counts) that a hash-to-brand lookup table can't give honestly."""
    try:
        if len(data) < 6 or data[0] != 0x16:  # handshake record
            return None
        pos = 5  # skip TLS record header (type, version, length)
        if data[pos] != 0x01:  # handshake type: ClientHello
            return None
        pos += 4  # skip handshake type + 3-byte length
        version = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        pos += 32  # random
        sid_len = data[pos]
        pos += 1 + sid_len
        cs_len = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        cipher_suites = [
            struct.unpack(">H", data[pos + i:pos + i + 2])[0]
            for i in range(0, cs_len, 2)
        ]
        pos += cs_len
        comp_len = data[pos]
        pos += 1 + comp_len

        extensions, curves, points = [], [], []
        if pos < len(data):
            ext_total_len = struct.unpack(">H", data[pos:pos + 2])[0]
            pos += 2
            end = pos + ext_total_len
            while pos + 4 <= end:
                ext_type = struct.unpack(">H", data[pos:pos + 2])[0]
                ext_len = struct.unpack(">H", data[pos + 2:pos + 4])[0]
                ext_data = data[pos + 4:pos + 4 + ext_len]
                extensions.append(ext_type)
                if ext_type == 0x000A and len(ext_data) >= 2:  # supported_groups
                    n = struct.unpack(">H", ext_data[0:2])[0]
                    curves = [
                        struct.unpack(">H", ext_data[2 + i:4 + i])[0]
                        for i in range(0, n, 2)
                    ]
                elif ext_type == 0x000B and len(ext_data) >= 1:  # ec_point_formats
                    n = ext_data[0]
                    points = list(ext_data[1:1 + n])
                pos += 4 + ext_len

        def nogrease(vals):
            return [v for v in vals if v not in GREASE]

        raw_cs, raw_ext = cipher_suites, extensions
        cipher_suites, extensions = nogrease(cipher_suites), nogrease(extensions)
        ja3_str = "%d,%s,%s,%s,%s" % (
            version,
            "-".join(str(v) for v in cipher_suites),
            "-".join(str(v) for v in extensions),
            "-".join(str(v) for v in nogrease(curves)),
            "-".join(str(v) for v in points),
        )
        return {
            "ja3": hashlib.md5(ja3_str.encode(), usedforsecurity=False).hexdigest(),  # JA3 is defined as MD5; a label, not a security use
            # Chrome/Firefox/Edge inject a GREASE value into the cipher list AND the extension
            # list on every handshake; curl/OpenSSL/Python/Go/Node TLS stacks normally never do.
            # This is the one structural trait solid enough to call "likely a real browser" --
            # a missing cipher/extension-list hash match is not, since library/OS/version drift
            # changes the hash constantly and we'd be guessing a brand from a coincidence.
            "grease": any(v in GREASE for v in raw_cs) or any(v in GREASE for v in raw_ext),
            "cipher_count": len(cipher_suites),
            "ext_count": len(extensions),
        }
    except (IndexError, struct.error):
        return None


MAX_BODY = 1 << 20
MAX_HEADERS = 64 * 1024
MAX_CONNECTIONS = 128


def _recv_until_headers(sock, cap=MAX_HEADERS) -> bytes:
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(4096)
        if not chunk:
            return head
        head += chunk
        if len(head) > cap:
            return head
    return head


def _read_http_request(sock) -> bytes | None:
    """Read a single HTTP request with a bounded, Content-Length-framed body."""
    head = _recv_until_headers(sock)
    if b"\r\n\r\n" not in head:
        return None
    header_end = head.index(b"\r\n\r\n") + 4
    if header_end > MAX_HEADERS:
        return None
    headers_blob, body = head[:header_end], head[header_end:]

    length_header = None
    for line in headers_blob.split(b"\r\n")[1:-2]:
        name, separator, value = line.partition(b":")
        if not name or name.strip() != name or not separator or name.lower() == b"transfer-encoding":
            return None
        if name.lower() == b"content-length":
            value = value.strip()
            if length_header is not None or not value.isdigit() or len(value) > len(str(MAX_BODY)):
                return None
            length_header = int(value)
    content_length = length_header or 0
    if content_length > MAX_BODY:
        return None
    body = bytearray(body[:content_length])
    while len(body) < content_length:
        chunk = sock.recv(content_length - len(body))
        if not chunk:
            return None
        body.extend(chunk)
    return headers_blob + body


PP2_SIG = b"\r\n\r\n\x00\r\nQUIT\n"


def parse_proxy_v2(head16: bytes, rest_reader):
    """PROXY protocol v2 (haproxy spec). `head16` = first 16 bytes; `rest_reader(n)` returns the next n bytes.
    Returns the source IP string for a PROXY command over TCP4/TCP6, "" for LOCAL (health check: keep the
    peer address) and raises ValueError for anything else. TLVs after the addresses are skipped."""
    if len(head16) != 16 or head16[:12] != PP2_SIG:
        raise ValueError("not a PROXY v2 header")
    ver_cmd, fam, length = head16[12], head16[13], struct.unpack(">H", head16[14:16])[0]
    if ver_cmd >> 4 != 2 or length > 512:
        raise ValueError("bad PROXY v2 version/length")
    payload = rest_reader(length) if length else b""
    if len(payload) != length:
        raise ValueError("short PROXY v2 payload")
    if ver_cmd & 0x0F == 0:  # LOCAL
        return ""
    if ver_cmd & 0x0F != 1:
        raise ValueError("unknown PROXY v2 command")
    if fam == 0x11 and length >= 12:    # TCP over IPv4
        return str(ipaddress.IPv4Address(payload[0:4]))
    if fam == 0x21 and length >= 36:    # TCP over IPv6
        return str(ipaddress.IPv6Address(payload[0:16]))
    raise ValueError("unsupported PROXY v2 family")


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _serve_connection(raw_sock, backend_host, backend_port, ssl_ctx, client_ip, timeout_s=10.0, trusted_lbs=()):
    """Fully blocking, one request/response, run in a thread per connection (ponytail: no
    pooling or keep-alive relay -- fine at honeypot volume, matches the original design).

    Deliberately NOT mixed with asyncio for the TLS leg: asyncio.open_connection() refuses a
    pre-wrapped SSLSocket outright ("Socket cannot be of type SSLSocket"), and the earlier
    private-API approach (_make_ssl_transport + a preface-replay socket wrapper) hung
    indefinitely against a real client (confirmed live with openssl s_client). Plain blocking
    sockets + the public ssl.wrap_socket() sidestep both failure modes entirely.
    """
    raw_sock.settimeout(timeout_s)
    # PROXY protocol v2 (2.7): only a trusted load balancer may supply the real client IP, and from it the
    # header is mandatory -- a trusted peer that does not send one is dropped, never guessed at.
    if trusted_lbs and any(ipaddress.ip_address(client_ip) in net for net in trusted_lbs):
        try:
            src = parse_proxy_v2(_recv_exact(raw_sock, 16), lambda n: _recv_exact(raw_sock, n))
        except (ValueError, OSError):
            raw_sock.close()
            return
        client_ip = src or client_ip
    hello = b""
    for _ in range(20):
        try:
            chunk = raw_sock.recv(65536, socket.MSG_PEEK)
        except OSError:
            chunk = b""
        if not chunk or chunk == hello:
            break
        hello = chunk
        if len(hello) >= 5:
            record_len = struct.unpack(">H", hello[3:5])[0]
            if len(hello) >= 5 + record_len:
                break
    parsed = parse_client_hello(hello) or {}

    try:
        ssl_sock = ssl_ctx.wrap_socket(raw_sock, server_side=True)
    except ssl.SSLError:
        raw_sock.close()
        return
    try:
        request = _read_http_request(ssl_sock)
        if not request or b"\r\n\r\n" not in request:
            return
        request = _inject_headers(request, parsed, client_ip)
        try:
            with socket.create_connection((backend_host, backend_port), timeout=timeout_s) as backend:
                backend.sendall(request)
                while True:
                    chunk = backend.recv(65536)
                    if not chunk:
                        break
                    ssl_sock.sendall(chunk)
        except OSError:
            pass
    finally:
        try:
            ssl_sock.close()
        except Exception:
            pass


def _inject_headers(request: bytes, parsed: dict, client_ip: str) -> bytes:
    header_end = request.index(b"\r\n\r\n") + 4
    head, rest = request[:header_end], request[header_end:]
    lines = head.split(b"\r\n")
    request_line, header_lines = lines[0], lines[1:-2]
    # Drop client-sent copies: the backend reads the FIRST occurrence, so a forged
    # X-Forwarded-For / X-JA3* would otherwise beat the values injected below.
    spoofable = (b"x-forwarded-for", b"x-ja3", b"x-ssl-ja3", b"x-ja3-grease")
    header_lines = [h for h in header_lines if h.lower().lstrip().split(b":", 1)[0].rstrip() not in spoofable]
    header_lines = [h for h in header_lines if not h.lower().startswith(b"connection:")]
    extra = [b"Connection: close"]
    ja3 = parsed.get("ja3", "")
    if ja3:
        extra.append(f"X-JA3: {ja3}".encode())
        extra.append(f"X-JA3-Grease: {1 if parsed.get('grease') else 0}".encode())
    extra.append(f"X-Forwarded-For: {client_ip}".encode())
    new_head = b"\r\n".join([request_line] + header_lines + extra + [b"", b""])
    return new_head + rest


class BoundedTLSServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, handler):
        self.slots = BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, handler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


def serve():
    port = int(os.environ.get("JA3_PROXY_PORT", "8443"))
    backend = os.environ.get("JA3_PROXY_BACKEND", "http://127.0.0.1:8000")
    backend = backend.split("://", 1)[-1]
    backend_host, _, backend_port = backend.partition(":")
    backend_port = int(backend_port or 80)

    base = os.path.dirname(os.path.abspath(__file__))
    cert = os.environ.get("JA3_PROXY_CERT", os.path.join(base, "certs", "cert.pem"))
    key = os.environ.get("JA3_PROXY_KEY", os.path.join(base, "certs", "key.pem"))

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(cert, key)

    trusted_lbs = [ipaddress.ip_network(c.strip(), strict=False)
                   for c in os.environ.get("JA3_PROXY_PROXY_PROTOCOL_FROM", "").split(",") if c.strip()]

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                _serve_connection(self.request, backend_host, backend_port, ssl_ctx, self.client_address[0],
                                  trusted_lbs=trusted_lbs)
            except OSError:
                pass

    print(f"ja3_proxy listening on :{port} -> {backend_host}:{backend_port}")
    with BoundedTLSServer(("0.0.0.0", port), Handler) as server:  # nosec B104 - public data-plane listener by design (control plane stays on loopback)
        server.serve_forever()


def demo():
    """Self-test: known synthetic ClientHello -> stable 32-char hex md5."""
    # Minimal synthetic TLS 1.2 ClientHello record (handcrafted, not from real
    # traffic): record header + handshake header + version + 32B random +
    # empty session id + 2 cipher suites + null compression + supported_groups
    # + ec_point_formats extensions.
    body = (
        b"\x03\x03" + b"\x00" * 32          # client_version + random
        + b"\x00"                            # session id len 0
        + b"\x00\x04" + b"\xc0\x2b\xc0\x2f"  # 2 cipher suites
        + b"\x01\x00"                        # compression methods: 1, null
    )
    ext_groups = b"\x00\x0a" + struct.pack(">H", 6) + struct.pack(">H", 4) + b"\x00\x17\x00\x18"
    ext_points = b"\x00\x0b" + struct.pack(">H", 2) + b"\x01\x00"
    extensions = ext_groups + ext_points
    body += struct.pack(">H", len(extensions)) + extensions

    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    record = b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake

    h1 = parse_client_hello(record)["ja3"]
    assert h1 is not None and len(h1) == 32 and all(c in "0123456789abcdef" for c in h1), h1
    h2 = parse_client_hello(record)["ja3"]
    assert h1 == h2, "JA3 hash must be stable for identical input"
    assert parse_client_hello(b"not a tls record") is None
    p = parse_client_hello(record)
    assert p["ja3"] == h1 and p["cipher_count"] == 2 and p["ext_count"] == 2 and p["grease"] is False, p
    print(f"demo OK: ja3={h1} grease={p['grease']} cs={p['cipher_count']} ext={p['ext_count']}")


if __name__ == "__main__":
    demo()
    if sys.argv[1:] != ["demo"]:
        serve()
