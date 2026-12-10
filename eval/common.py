"""Shared helpers for the demo rehearsal and the evaluation harnesses."""
import socket
import time
import urllib.error
import urllib.request


def fetch(opener, url, headers, data=None, method=None):
    req = urllib.request.Request(url, headers=headers, data=data, method=method)
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def wait(port):
    for _ in range(150):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise SystemExit(f"port {port} never opened")
