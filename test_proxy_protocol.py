"""Phase 2.7: PROXY protocol v2 on the sensor edge (ja3_proxy). Unit: header parsing. End to end: a trusted LB
supplies the real client IP (backend sees it in X-Forwarded-For); an untrusted peer cannot.
Run: python test_proxy_protocol.py"""
import datetime
import os
import socket
import ssl
import struct
import tempfile
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import ja3_proxy as jp


def pp2(src, fam=0x11, cmd=0x21, tlv=b""):
    if fam == 0x11:
        addr = socket.inet_aton(src) + socket.inet_aton("10.0.0.1") + struct.pack(">HH", 40000, 8443)
    else:
        addr = socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, "::1") + struct.pack(">HH", 40000, 8443)
    body = addr + tlv
    return jp.PP2_SIG + bytes([cmd, fam]) + struct.pack(">H", len(body)) + body


def parse(raw):
    rest = raw[16:]
    return jp.parse_proxy_v2(raw[:16], lambda n: rest[:n])


assert parse(pp2("203.0.113.9")) == "203.0.113.9"
assert parse(pp2("2001:db8::7", fam=0x21)) == "2001:db8::7"
assert parse(pp2("203.0.113.9", tlv=b"\x04\x00\x03abc")) == "203.0.113.9"      # TLVs skipped
assert parse(jp.PP2_SIG + bytes([0x20, 0x00]) + b"\x00\x00") == ""             # LOCAL = health check
for bad in (b"GET / HTTP/1.1\r\n\r\n", pp2("1.2.3.4")[:20], jp.PP2_SIG + bytes([0x11, 0x11]) + b"\x00\x0c" + b"\0" * 12,
            jp.PP2_SIG + bytes([0x21, 0x11]) + b"\xff\xff"):
    try:
        parse(bad.ljust(16, b"\0"))
        raise SystemExit(f"accepted bad header {bad[:20]!r}")
    except ValueError:
        pass
print("ok   PROXY v2 header parsing (v4, v6, TLV, LOCAL, malformed)")

# --- end to end -------------------------------------------------------------------------------------
tmp = tempfile.mkdtemp()
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
cf, kf = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
open(cf, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
open(kf, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cf, kf)

seen = []
bs = socket.socket(); bs.bind(("127.0.0.1", 0)); bs.listen(5)


def backend():
    while True:
        try:
            c, _ = bs.accept()
        except OSError:
            return
        data = c.recv(65536)
        seen.append(data)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        c.close()


threading.Thread(target=backend, daemon=True).start()


def run_proxy(trusted, send_header):
    """One connection through _serve_connection; returns the X-Forwarded-For the backend received (or None)."""
    lst = socket.socket(); lst.bind(("127.0.0.1", 0)); lst.listen(1)
    seen.clear()

    def srv():
        c, addr = lst.accept()
        jp._serve_connection(c, "127.0.0.1", bs.getsockname()[1], ctx, addr[0], timeout_s=3, trusted_lbs=trusted)

    t = threading.Thread(target=srv, daemon=True); t.start()
    s = socket.create_connection(lst.getsockname(), timeout=3)
    if send_header:
        s.sendall(pp2("203.0.113.9"))
    cctx = ssl.create_default_context(); cctx.check_hostname = False; cctx.verify_mode = ssl.CERT_NONE
    try:
        ts = cctx.wrap_socket(s, server_hostname="localhost")
        ts.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n")
        ts.recv(4096)
    except (ssl.SSLError, OSError):
        pass
    t.join(5); lst.close()
    for line in (seen[0] if seen else b"").split(b"\r\n"):
        if line.lower().startswith(b"x-forwarded-for:"):
            return line.split(b":", 1)[1].strip().decode()
    return None


lb = [jp.ipaddress.ip_network("127.0.0.0/8")]
assert run_proxy(lb, True) == "203.0.113.9", "trusted LB's PROXY header must set the client IP (and beat a forged XFF)"
assert run_proxy([], False) == "127.0.0.1", "no PROXY config: peer address, forged XFF dropped"
assert run_proxy([], True) is None, "untrusted peer sending a PROXY header must NOT be believed (TLS fails)"
assert run_proxy(lb, False) is None, "trusted LB that sends no PROXY header is dropped"
print("ok   trusted LB sets client IP; untrusted peer cannot; missing header from LB is dropped")
bs.close()
print("proxy protocol ok")
