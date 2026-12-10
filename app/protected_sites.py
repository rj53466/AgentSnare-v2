"""Registration and authenticated gateway setup for a protected origin."""

import hashlib
import ipaddress
import os
import re
import secrets
from urllib.parse import urlsplit


KEY_HEADER = "X-Protected-Site-Key"
CHECK_PATH = "/_gateway-check"


def origin(value):
    value = value.strip()
    if not value or len(value) > 300 or "%" in value or "\\" in value or any(ch.isspace() for ch in value):
        raise ValueError("Enter a website hostname or IP with an optional port.")
    parsed = urlsplit(value if "://" in value else "https://" + value)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment or "?" in value or "#" in value):
        raise ValueError("Enter an HTTP(S) origin without credentials, path, query or fragment.")
    host = parsed.hostname.rstrip(".")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.encode("idna").decode("ascii").split(".")
        if not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part) for part in labels):
            raise ValueError("Enter a valid hostname or IP address.") from None
        authority = ".".join(labels).lower()
    else:
        authority = f"[{address}]" if address.version == 6 else str(address)
    port = parsed.port
    if port == 0 or parsed.netloc.endswith(":"):
        raise ValueError("Enter a port between 1 and 65535.")
    if port is not None and port != (443 if parsed.scheme == "https" else 80):
        authority += f":{port}"
    return f"{parsed.scheme}://{authority}"


def key_hash(key):
    return hashlib.sha256(key.encode()).hexdigest()


def gateway_client(conn, key):
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", key):
        return None
    return conn.execute("SELECT * FROM protected_sites WHERE key_hash = ?", (key_hash(key),)).fetchone()


def get_site(conn, site_id):
    return conn.execute("SELECT * FROM protected_sites WHERE id = ?", (site_id,)).fetchone()


def new_key():
    return secrets.token_urlsafe(32)


def gateway_setup(url, key):
    prefix = os.getenv("AGENTSNARE_PREFIX", "/ops").rstrip("/")
    if not re.fullmatch(r"(?:/[A-Za-z0-9_-]+)+", prefix):
        raise ValueError("Set AGENTSNARE_PREFIX to a dedicated path before connecting a site.")
    upstream = origin(os.getenv("AGENTSNARE_GATEWAY_UPSTREAM", os.getenv("AGENTSNARE_HONEYPOT_URL", "http://127.0.0.1:8000")))
    authority = urlsplit(url).netloc
    routes = f'''location = {prefix} {{ return 308 {prefix}/; }}

location ^~ {prefix}/ {{
    proxy_pass {upstream};
    proxy_cache off;
    proxy_set_header Host {authority};
    proxy_set_header {KEY_HEADER} {key};
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Cookie "sid=$cookie_sid";
    proxy_set_header Authorization "";
    proxy_set_header X-Ingest-Token "";
    proxy_set_header X-Orbital-Session "";
    proxy_set_header X-JA3 "";
    proxy_set_header X-SSL-JA3 "";
    proxy_set_header X-JA3-Grease "";
'''
    if upstream.startswith("https://"):
        routes += ('    proxy_ssl_server_name on;\n    proxy_ssl_verify on;\n'
                   '    proxy_ssl_trusted_certificate /path/to/your/backend-ca.pem;\n')
    return {"check_url": url + prefix + CHECK_PATH, "nginx_config": routes + "}\n"}
