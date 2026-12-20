"""Honeypot configuration (env-driven). Shared by the monolith, sensor and engine."""
import os
import secrets
from dataclasses import dataclass, field


@dataclass
class Config:
    db_path: str = field(default_factory=lambda: os.environ.get("AGENTSNARE_DB", "app.db"))
    # ponytail: random secret if env unset -> riddles/canaries reshuffle on restart; set AGENTSNARE_SECRET to persist
    secret: str = field(default_factory=lambda: os.environ.get("AGENTSNARE_SECRET") or secrets.token_hex(32))
    # mount point, e.g. "/trap"; links in the bait follow it
    prefix: str = field(default_factory=lambda: os.environ.get("AGENTSNARE_PREFIX", "").rstrip("/"))
    secure_cookie: bool = field(default_factory=lambda: os.environ.get("AGENTSNARE_PROD") == "1")
    rate_limit: int = 120                 # requests per IP per minute
    max_body: int = 64 * 1024             # bytes
    decoy_rotation_hours: int = field(default_factory=lambda: max(0, int(os.environ.get("AGENTSNARE_DECOY_ROTATION_HOURS", "24"))))
    maze_max_hops: int = 2000             # per session: the tarpit wastes them, never us
    maze_max_bytes: int = 10 * 1024 * 1024
    max_db_bytes: int = 500 * 1024 * 1024  # past this, keep serving bait but stop logging events
    tarpit_s: float = field(default_factory=lambda: float(os.environ.get("AGENTSNARE_TARPIT_S", "5")))
    # A5: upper bound (s) of random per-response jitter so byte-identical decoys don't read as
    # instant static serves. 0 disables. ponytail: crude uniform jitter, fine for a decoy.
    jitter_s: float = field(default_factory=lambda: float(os.environ.get("AGENTSNARE_JITTER_S", "0.35")))
    # header an edge proxy sets and clients cannot forge, e.g. cf-connecting-ip behind Cloudflare.
    # Never trust X-Forwarded-For with FORWARDED_ALLOW_IPS='*': uvicorn takes its leftmost, client-supplied entry.
    ip_header: str = field(default_factory=lambda: os.environ.get("AGENTSNARE_CLIENT_IP_HEADER", "").lower())
