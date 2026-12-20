"""Plain-HTTP listener that 301-redirects every request to the HTTPS public port, like a stock web server.

Usage: python scripts/http_redirect.py <listen_port> <https_port>
Sends no Server header (the HTTPS side sends none either), so it doesn't fingerprint as Python.
"""
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN, HTTPS = int(sys.argv[1]), int(sys.argv[2])
HOST_OK = re.compile(r"^[A-Za-z0-9.\-]{1,253}$|^\[[0-9A-Fa-f:]{2,45}\]$")


class Redirect(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _go(self):
        raw = (self.headers.get("Host") or "").strip()
        host = raw[1:].split("]")[0].join("[]") if raw.startswith("[") else raw.split(":")[0]
        if not HOST_OK.match(host):
            host = self.connection.getsockname()[0]  # no/odd Host header: the address the client actually dialled
        port = "" if HTTPS == 443 else f":{HTTPS}"
        path = self.path if self.path.startswith("/") else "/"
        body = b"<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
        self.send_response_only(301)
        self.send_header("Date", self.date_time_string())
        self.send_header("Location", f"https://{host}{port}{path}")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(0 if self.command == "HEAD" else len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _go

    def send_error(self, code, message=None, explain=None):
        # Stock BaseHTTPRequestHandler error pages fingerprint as Python; answer like nginx instead.
        reason = {400: "Bad Request", 414: "Request-URI Too Large", 431: "Request Header Fields Too Large"}.get(code, "Bad Request")
        body = f"<html>\r\n<head><title>{code} {reason}</title></head>\r\n<body>\r\n<center><h1>{code} {reason}</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n".encode()
        self.close_connection = True
        try:
            self.send_response_only(code)
            self.send_header("Date", self.date_time_string())
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print(f"http redirect listening on :{LISTEN} -> https port {HTTPS}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", LISTEN), Redirect).serve_forever()  # nosec B104 - public redirect by design
