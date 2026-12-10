import asyncio
import functools
import re
import socket
import urllib.request
import logging

logger = logging.getLogger(__name__)

# A reliable, low-volume IP blocklist for demonstration
FEED_URL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset"

BAD_IPS = set()

def update_feed():
    """Downloads an external threat feed of known bad IPs."""
    global BAD_IPS
    try:
        req = urllib.request.Request(FEED_URL, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=10) as response:
            lines = response.read().decode('utf-8').splitlines()
        
        new_ips = set()
        for line in lines:
            line = line.strip()
            if line and not line.startswith('#'):
                # Handle CIDRs simply by taking the base IP (or we could use ipaddress module)
                ip = line.split('/')[0]
                new_ips.add(ip)
        
        if new_ips:
            BAD_IPS = new_ips
            logger.info(f"Loaded {len(BAD_IPS)} bad IPs from threat feed.")
    except Exception as e:
        logger.error(f"Failed to fetch threat feed: {e}")

async def background_updater():
    """Periodically update the threat feed."""
    while True:
        await asyncio.to_thread(update_feed)
        await asyncio.sleep(3600)  # Update every hour

def is_bad_ip(ip: str) -> bool:
    return ip in BAD_IPS


# Search-engine crawlers, verified by forward-confirmed reverse DNS (the method Google/Bing document).
# UA alone is never trusted: an agent can claim "Googlebot" for free.
CRAWLER_UA = re.compile(r"googlebot|bingbot", re.I)
CRAWLER_HOSTS = (".googlebot.com", ".google.com", ".googleusercontent.com", ".search.msn.com")


@functools.lru_cache(maxsize=4096)
def _fcrdns_ok(ip):
    # ponytail: blocking DNS, cached per IP; only runs for UAs claiming a search crawler
    try:
        host = socket.gethostbyaddr(ip)[0].lower()
        return host.endswith(CRAWLER_HOSTS) and ip in socket.gethostbyname_ex(host)[2]
    except OSError:
        return False


def verified_crawler(ip, ua):
    """True only for a search crawler whose IP reverse-resolves to the vendor AND resolves back."""
    return bool(CRAWLER_UA.search(ua or "")) and _fcrdns_ok(ip)
