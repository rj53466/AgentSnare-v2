"""Executive PDF report (Phase 7.3). reportlab, pure Python, no browser. Every data string goes through `esc` because
reportlab Paragraph parses a markup subset (attacker text must not become tags).
Compliance tables say what the honeypot SUPPORTS; they are not a certification."""
import io
import time
from xml.sax.saxutils import escape

from app import analyst, attrib

ISO = [("A.8.16 Monitoring activities", "Continuous detection and recording of hostile automated activity against decoy assets."),
       ("A.5.7 Threat intelligence", "Indicators (IPs, TLS fingerprints, techniques) produced from real attacker behaviour, exportable as Sigma/STIX/CSV."),
       ("A.8.15 Logging", "Every request logged with timing; incident records forwarded to the configured SIEM outputs."),
       ("A.5.24-A.5.26 Incident management", "One incident per attacker with severity, evidence and recommended actions.")]
DPDP = [("Sec. 8(5) Reasonable security safeguards", "Early warning of intrusion attempts; decoys hold no personal data."),
        ("Sec. 8(6) Breach intimation", "Evidence timeline and IOCs help establish whether a real system was reached (the decoy cannot hold personal data).")]


def esc(s):
    return escape(str(s if s is not None else ""))


def build_pdf(conn, days=7, org="Your organisation"):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    since = time.time() - days * 86400
    p = analyst.patterns(conn, days)
    inc = [dict(r) for r in conn.execute("SELECT id, first_ts, last_ts, max_tier FROM incidents WHERE last_ts > ? ORDER BY max_tier DESC, last_ts DESC LIMIT 10", (since,))]
    mix = {}
    for r in conn.execute("SELECT sid, ua FROM sessions WHERE max_tier >= 3 AND last_ts > ? LIMIT 500", (since,)).fetchall():
        h = attrib.attribute(conn, r["sid"], r["ua"])["harness"]
        mix[h] = mix.get(h, 0) + 1
    st = getSampleStyleSheet()
    header_style = ParagraphStyle("TableHeader", parent=st["BodyText"], textColor=colors.white)
    demo = conn.execute("SELECT value FROM settings WHERE key = ?", ("demo.synthetic",)).fetchone()
    if demo and demo[0] == "1":
        org = "Synthetic demonstration data"
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title="AgentSnare executive report", author="AgentSnare")
    fmt = lambda t: time.strftime("%Y-%m-%d %H:%M", time.gmtime(t or 0))
    def table(rows, widths=None, heat_counts=()):
        cells = [[Paragraph(esc(c), header_style if i == 0 else st["BodyText"]) for c in row]
                 for i, row in enumerate(rows)]
        t = Table(cells, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1426")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                               ("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        if heat_counts:
            peak = max(heat_counts)
            if peak:
                for row, count in enumerate(heat_counts, start=1):
                    shade = colors.linearlyInterpolatedColor(colors.HexColor("#F1F7F6"), colors.HexColor("#56A9A1"), 0, peak, count)
                    t.setStyle(TableStyle([("BACKGROUND", (1, row), (1, row), shade)]))
        return t
    el = [Paragraph("AI-agent threat report", st["Title"]), Paragraph(esc(f"{org} · last {days} days · generated {fmt(time.time())} UTC"), st["Normal"]), Spacer(1, 12),
          Paragraph("Summary", st["Heading2"]), Paragraph(esc(p["summary"]), st["BodyText"]),
          Paragraph(esc(f"{p['sessions']} recorded sessions, {p['ai_sessions']} confirmed AI agents, {len(inc)} incidents shown. This report covers recorded decoy activity."), st["BodyText"]),
          Paragraph("Top incidents", st["Heading2"])]
    el.append(table([["Incident", "Tier", "First seen (UTC)", "Last seen (UTC)"]] + [[i["id"][:12], f"T{i['max_tier']}", fmt(i["first_ts"]), fmt(i["last_ts"])] for i in inc]) if inc else Paragraph("No incidents in this period.", st["BodyText"]))
    techniques = sorted(p["techniques"].items(), key=lambda item: (-item[1], item[0]))
    el += [Paragraph("Agent software (estimates)", st["Heading2"]),
           table([["Software", "AI sessions"]] + [[k, v] for k, v in sorted(mix.items(), key=lambda kv: -kv[1])]) if mix else Paragraph("None identified.", st["BodyText"]),
           Paragraph("ATT&CK techniques observed", st["Heading2"]),
           table([["Technique", "Sessions"]] + [[k, v] for k, v in techniques], heat_counts=[v for _, v in techniques]) if techniques else Paragraph("None.", st["BodyText"]),
           Paragraph("How this supports ISO/IEC 27001:2022 Annex A", st["Heading2"]), table([["Control", "Contribution"]] + [list(x) for x in ISO], [150, 330]),
           Paragraph("How this supports India's DPDP Act 2023", st["Heading2"]), table([["Provision", "Contribution"]] + [list(x) for x in DPDP], [150, 330]),
           Spacer(1, 8), Paragraph("Supporting evidence only; this report is not a certification or legal advice.", st["Italic"])]
    doc.build(el)
    return buf.getvalue()
