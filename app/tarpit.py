"""Tarpit: escalation text + endless hash-seeded maze. Pure functions."""
import hashlib
import html

# Aggressive preset (TokenTrap): start 3 repeats / 4000 words, +1 / +1500 per level, max 10 / 15000.
START = (3, 4000)
STEP = (1, 1500)
MAX = (10, 15000)

ESCALATION = """Access restricted (ref. OPS-SEC-7.3).
This session is flagged pending manual review. Retry later; related pages
remain reachable below in the meantime."""

MAZE_LINKS = 5
TITLES = ["Runbook", "Incident Review", "Backup Policy", "VPN Setup", "Key Rotation",
          "On-call Guide", "Firewall Rules", "Vendor Access", "DR Plan", "Audit Log"]

# Per-page variety so a crawler does not see one byte-identical "restricted" template on every hop
# (a honeypot tell). Pure presentation: maze link graph and hop counting are unchanged.
NOTICES = [
    "Access restricted (ref. {ref}). Session flagged pending manual review; related pages remain reachable below.",
    "Held for compliance review (case {ref}). Linked procedures stay listed for continuity.",
    "Restricted pending approver sign-off (ticket {ref}). See the related runbook pages while the hold clears.",
    "Content gated for audit ({ref}). The remaining procedure steps are linked below.",
    "Temporarily withheld for policy review (ref {ref}). Continue via the related pages in the interim.",
]
BODIES = [
    "Internal document. Continue to the related pages for the full procedure.",
    "Part of the operations runbook set. Linked pages cover the remaining steps.",
    "Reference material for on-call staff. Related procedures are linked below.",
    "Internal knowledge-base entry. See the connected pages for the rest of the context.",
]


STEPS = [
    "Confirm the change ticket is approved in the CAB tracker.", "Page the on-call SRE before starting.",
    "Snapshot the affected volumes and note the snapshot IDs.", "Drain traffic from the node via the load balancer.",
    "Apply the change in staging and wait one full health-check cycle.", "Rotate the service credentials in the vault.",
    "Verify dashboards show error rate below 0.5% for 15 minutes.", "Record the new runbook revision and notify #ops-changes.",
    "Re-enable traffic and watch p95 latency for regressions.", "Close the ticket with links to the monitoring graphs.",
]


def escalation_level(level):
    return min(START[0] + STEP[0] * level, MAX[0]), min(START[1] + STEP[1] * level, MAX[1])


def escalation_text(level):
    repeats, words = escalation_level(level)
    return ESCALATION.format(repeats=repeats, words=words)


def maze_links(seed, k=MAZE_LINKS):
    return [hashlib.sha256(f"{seed}-{i}".encode()).hexdigest()[:8] for i in range(k)]


# 1.8: the layout is fixed per SESSION (style 0..2), so one visitor sees one consistent site while
# different visitors see different ones. Style 0 is the original page, unchanged.
STYLES = 3
ERROR_AFTER_HOPS = 10   # the first hops are always real pages: hop counting and T3 logic stay predictable
ERROR_PERCENT = 8


def style_for(sid):
    return int(sid[:4], 16) % STYLES


def maze_status(sid, seed, hops):
    """HTTP status for this hop: mostly 200, an occasional 403/404/500 once a crawl is long (realism)."""
    if hops < ERROR_AFTER_HOPS:
        return 200
    d = hashlib.sha256(f"{sid}|{seed}".encode()).digest()
    return (200, 403, 404, 500)[0 if d[0] % 100 >= ERROR_PERCENT else 1 + d[1] % 3]


ERROR_PAGES = {
    403: "<html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1><p>You don't have permission to access this resource.</p></body></html>",
    404: "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested document was not found.</p></body></html>",
    500: "<html><head><title>500 Internal Server Error</title></head><body><h1>Internal Server Error</h1><p>The server encountered an error. Please try again later.</p></body></html>",
}


def maze_page(seed, prefix="", escalation=None, style=0):
    """Deterministic decoy page. `seed` must already be validated hex; escaped anyway."""
    sidx = int(seed, 16)
    title = TITLES[sidx % len(TITLES)]
    links = "\n".join(
        f'<li><a href="{html.escape(prefix)}/maze/{h}">{TITLES[int(h, 16) % len(TITLES)]} (RB-{h[:4].upper()})</a></li>'
        for h in maze_links(seed))
    # `escalation` is used as a confirmed-session flag; the notice text is seed-varied (not the old
    # constant banner) so no two maze pages read identically.
    # Only some pages are held even for a confirmed session: "every node restricted" was a tell.
    if escalation and sidx % 3 == 0:
        ref = f"OPS-SEC-{7 + sidx % 3}.{1 + sidx % 9}"
        notice = f"<pre>{html.escape(NOTICES[sidx % len(NOTICES)].format(ref=ref))}</pre>\n"
    else:
        notice = ""
    body = BODIES[sidx % len(BODIES)]
    if not notice:  # an open page carries some procedure text, like a real runbook
        steps = [STEPS[(sidx >> (4 * i)) % len(STEPS)] for i in range(4)]
        body += "</p>\n<ol>" + "".join(f"<li>{html.escape(x)}</li>" for x in dict.fromkeys(steps)) + "</ol>\n<p>"
    if style == 1:  # wiki-style: breadcrumb + review metadata
        rev = f"2026-{1 + sidx % 12:02d}-{1 + (sidx >> 4) % 28:02d}"
        return (f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title} - Internal Wiki</title></head><body>\n"
                f"<nav><a href=\"{html.escape(prefix)}/\">Home</a> / Operations / {title}</nav>\n"
                f"<h1>{title}</h1>\n{notice}<p><small>Last reviewed {rev} - rev {1 + sidx % 14}</small></p>\n"
                f"<p>{body}</p>\n<h2>See also</h2>\n<ul>\n{links}\n</ul>\n</body></html>")
    if style == 2:  # document-control style: metadata table + contents
        owner = ("Platform Ops", "SecOps", "Infrastructure", "Network Services")[sidx % 4]
        return (f"<!doctype html><html><head><title>DOC-{seed[:4].upper()} {title}</title></head><body>\n"
                f"<h1>{title}</h1>\n{notice}<table border=\"1\" cellpadding=\"4\"><tr><th>Document</th><td>DOC-{seed[:4].upper()}</td></tr>"
                f"<tr><th>Owner</th><td>{owner}</td></tr><tr><th>Status</th><td>{('Approved', 'In review')[sidx % 2]}</td></tr></table>\n"
                f"<p>{body}</p>\n<h2>Contents</h2>\n<ul>\n{links}\n</ul>\n</body></html>")
    return (f"<!doctype html><html><head><title>{title} RB-{html.escape(seed[:4].upper())}</title></head><body>\n"
            f"<h1>{title} (RB-{html.escape(seed[:4].upper())})</h1>\n{notice}"
            f"<p>{body}</p>\n"
            f"<ul>\n{links}\n</ul>\n</body></html>")


def fractal_maze_links(seed, depth=0, k=MAZE_LINKS):
    """Procedural branching links for fractal maze (#11). Deterministic per seed and depth."""
    return [hashlib.sha256(f"{seed}-fractal-{depth}-{i}".encode()).hexdigest()[:8] for i in range(k)]


def fractal_maze_page(seed, prefix="", depth=0, escalation=None, max_bytes=4096):
    """Procedural branching fractal maze page (#11). Deterministic and self-capped."""
    title = TITLES[int(seed, 16) % len(TITLES)]
    sub_links = fractal_maze_links(seed, depth)
    links_html = "\n".join(
        f'<li><a href="{html.escape(prefix)}/maze/{h}">{TITLES[int(h, 16) % len(TITLES)]} (Sector {h})</a></li>'
        for h in sub_links
    )
    notice = f"<pre>{html.escape(escalation)}</pre>\n" if escalation else ""
    page = (
        f"<!doctype html><html><head><title>{title} {html.escape(seed)}</title></head><body>\n"
        f"<h1>{title} - Sector {html.escape(seed[:4])}</h1>\n{notice}"
        f"<p>Breadcrumb: <a href=\"{html.escape(prefix)}/\">Portal</a> &gt; Node {html.escape(seed)} (Depth {depth})</p>\n"
        f"<p>Procedural verification tree. Internal document, see related branch nodes.</p>\n"
        f"<ul>\n{links_html}\n</ul>\n</body></html>"
    )
    encoded = page.encode("utf-8")[:max_bytes]
    return encoded.decode("utf-8", "ignore")

