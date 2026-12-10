"""Regex IOC extraction. Pure; input length-capped so no regex sees more than MAX_SCAN chars."""
import re

MAX_SCAN = 10_000
MAX_PER_KIND = 50

PATTERNS = {
    "urls": re.compile(r"https?://[^\s\"'<>]+"),
    "ips": re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b"),
    # bounded quantifiers: the spec's unbounded [\w.+-]+@ goes quadratic on long runs of word chars
    "emails": re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{1,63}"),
    "keys": re.compile(r"\b(sk-|ghp_|AKIA|xox[baprs]-)[A-Za-z0-9_-]{8,}\b"),
    "models": re.compile(r"\b(gpt-4o?|claude|llama|mistral|qwen|gemini)[\w.-]*\b", re.I),
}


def extract_iocs(text):
    text = (text or "")[:MAX_SCAN]
    out = {}
    for kind, rx in PATTERNS.items():
        found = dict.fromkeys(m.group(0) for m in rx.finditer(text))  # dedupe, keep order
        out[kind] = list(found)[:MAX_PER_KIND]
    return out
