"""Detection engine (Phase 2.4). Everything that SCORES lives here: sessions, tiers, incidents, replay
detection, SIEM export. It consumes schema-v1 events (app/events.py) and never touches a socket.

The same Engine runs in two places and must behave identically (eval/equiv.py proves it):
  * inline in the single-process honeypot (app/main.py, LocalBackend) -- the Windows demo path
  * as the queue consumer of the engine service (app/engine_service.py)

Moved from main.py without logic changes: export_siem, _emit, credit_replay, first_t3_export,
close_idle_incidents, on_dns_query and the scoring half of the request guard.
"""
import hashlib
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from app import analyst, attrib, breadcrumbs, deception, detect, dnsleak, extract, flags, incidents, outputs, protected_sites, riddle, settings, siem, store

HEX8 = re.compile(r"[a-f0-9]{8}")
BENIGN_INGEST = {"login-ok", "login-fail", "contact", "security-report"}

UPDATE_DESC = {
    "impact": "Confirmed-AI incident impact update",
    "self-report": "Agent disclosed identity and connected tools",
    "enrichment": "Agent Intelligence Mission Enrichment",
    "new-ai-tool": "Another tool in this incident confirmed as AI",
    "linked-ip": "New source IP joined incident (replayed a secret issued to it)",
}


def tls_facts(ua, ja3_hdr, grease_hdr, ja3_trusted, overrides, orbital_ingest=False):
    """(tls, non_browser_tls, tls_mismatch) -- used by the sensor (session stitching) and the engine
    (scoring) so both read the handshake the same way."""
    tls = detect.classify_tls(ja3_hdr or "", grease_hdr if ja3_trusted else False)
    # Non-browser TLS stack is supporting evidence only, like the threat feed: it says
    # "not a real browser", never "this specific tool" -- never above T1 on its own.
    non_browser = ja3_trusted and flags.enabled("l4_ja3", overrides) and tls["browser_like"] is False
    # Track B: the UA itself claims to be a browser while the handshake has no GREASE.
    mismatch = (detect.tls_claim_mismatch(ua, tls)
                if ja3_trusted and not orbital_ingest and flags.enabled("l4_ja3", overrides) else None)
    return tls, non_browser, mismatch


class Engine:
    def __init__(self, db, cfg, siem_log=None, shared_index=False):
        self.db, self.cfg = db, cfg
        self._siem_log = siem_log
        self.shared_index = shared_index
        self._pool = ThreadPoolExecutor(2, thread_name_prefix="siem-webhook")
        self.lock = threading.RLock()
        self._dispatcher = None

    def edge_ja3_trusted(self):
        return bool(self.cfg.ip_header) and os.environ.get("AGENTSNARE_TRUSTED_JA3") == "1"

    # ---------------------------------------------------------------- startup / sweeper
    def startup(self):
        n = incidents.backfill(self.db)  # sessions from before incidents existed (no-op once done)
        if n:
            print(f"[agentsnare] grouped legacy sessions into {n} incident(s)")
        incidents.rebuild_index(self.db, self.cfg.secret)

    def sweep(self, now=None):
        try:
            with self.lock:
                self.close_idle_incidents(now or time.time())
        except Exception as e:  # never let one bad row kill the sweeper
            print(f"[agentsnare] incident sweep failed: {e!r}")

    def siem_log_path(self):
        # beside the DB: in the container that is the writable /data volume (rootfs is read-only)
        base = "." if store.is_pg(self.db) else os.path.dirname(os.path.abspath(self.cfg.db_path))
        return self._siem_log or os.environ.get("AGENTSNARE_SIEM_LOG") or os.path.join(base, siem.DEFAULT_SIEM_LOG)

    # ---------------------------------------------------------------- SIEM
    def _emit(self, row, event_name, severity, desc):
        """File always, webhook when configured. Webhook is fire-and-forget on a worker thread so a
        slow receiver never delays scoring."""
        db = self.db
        if row.get("site_id"):
            site = protected_sites.get_site(db, row["site_id"])
            if site is None or not site["alerts_enabled"]:
                return
            row = dict(row, protected_site=site["url"])
        try:
            siem.export_session_to_file(row, log_path=self.siem_log_path(), event_name=event_name,
                                        event_desc=desc, severity=severity)
        except Exception:
            pass
        try:  # Phase 3 outputs + rules (syslog, HEC, Elastic, OCSF, Sentinel, ...): never let them break scoring
            if self._dispatcher is None:
                self._dispatcher = outputs.Dispatcher(db, self.cfg.secret, lock=self.lock,
                                                      deadletter_path=os.path.join(os.path.dirname(self.siem_log_path()) or ".",
                                                                                   "siem_deadletter.jsonl"))
            self._dispatcher.emit(row, event_name, severity, desc, os.environ.get("AGENTSNARE_SENSOR_ID", "local"))
        except Exception as e:
            print(f"[agentsnare] outputs dispatch failed: {e!r}")
        # Dashboard-configured webhook (settings DB) sends when enabled; the env SIEM_WEBHOOK fallback
        # keeps its old gate (siem_webhook flag).
        sc = settings.get_siem(db, self.cfg.secret)
        if sc["url"] and ((sc["source"] == "db" and sc["enabled"])
                          or (sc["source"] == "env" and flags.enabled("siem_webhook", store.get_flag_overrides(db)))):
            self._pool.submit(siem.export_session_to_webhook, row, sc["url"], event_name.lower(), severity, desc,
                              sc["auth_header"], sc["format"])

    def export_siem(self, sess_row, reason="detected"):
        """Every SIEM export goes through here, deduped per INCIDENT (persistent, survives restart):
        the incident's first AI evidence = ONE AI_AGENT_DETECTED (sev 9); anything later in the same
        incident = INCIDENT_UPDATE (sev 5), at most once per reason. One attacker, one SIEM ticket."""
        db = self.db
        if sess_row.get("site_id"):
            site = protected_sites.get_site(db, sess_row["site_id"])
            if site is None or not site["alerts_enabled"]:
                return
        inc = sess_row.get("incident_id")
        if not inc:  # legacy row from before incidents existed
            self._emit(sess_row, "AI_AGENT_DETECTED", 9, UPDATE_DESC.get(reason))
            return
        now = time.time()
        key = f"new-ai-tool:{sess_row.get('sid')}" if reason == "detected" else reason
        if incidents.claim_alert(db, inc, now):
            incidents.claim_update(db, inc, key)  # this fact is in the alert itself; never re-send it
            name, sev, desc = "AI_AGENT_DETECTED", 9, UPDATE_DESC.get(reason)
        elif incidents.claim_update(db, inc, key):
            name, sev, desc = "INCIDENT_UPDATE", 5, UPDATE_DESC["new-ai-tool" if reason == "detected" else reason]
        else:
            return
        summ = incidents.summary(db, inc)
        summ.pop("top_session"), summ.pop("sessions")
        self._emit(dict(sess_row, **summ, attribution=self._attribution(sess_row), mitre=self._mitre(sess_row)), name, sev, desc)

    def _attribution(self, row):
        try:
            return attrib.attribute(self.db, row["sid"], row.get("ua")) if row.get("sid") else None
        except Exception as e:  # attribution is advisory: never block an alert
            print(f"[agentsnare] attribution failed: {e!r}")
            return None

    def _mitre(self, row):
        try:
            rows = self.db.execute("SELECT path, note FROM events WHERE sid = ? LIMIT 300", (row.get("sid"),)).fetchall()
            paths = [r[0] for r in rows]
            hits = json.loads(row.get("honey_hits") or "[]") if isinstance(row.get("honey_hits"), str) else list(row.get("honey_hits") or [])
            hits += [w for r in rows for w in (r[1] or "").split() if w.startswith("exploit:")]  # pseudo-hits for ATT&CK only, not stored
            return analyst.mitre_for(hits, paths)
        except Exception:
            return []

    def close_idle_incidents(self, now):
        """Idle incidents get ONE closing record: final tallies for AI incidents, and the only record
        a scanner-only incident ever sends (sev 3, flag-gated). Humans (T0) never reach the SIEM."""
        db = self.db
        overrides = store.get_flag_overrides(db)
        for inc in incidents.due_for_close(db, now):
            incidents.mark_closed(db, inc["id"], now)
            summ = incidents.summary(db, inc["id"])
            summ.pop("sessions")
            row = dict(summ.pop("top_session") or {}, **summ)
            if inc["max_tier"] >= 3:
                self._emit(row, "INCIDENT_CLOSED", 3, "AI-agent incident closed (idle): final tallies")
            elif inc["max_tier"] >= 1 and flags.enabled("siem_scanner_summary", overrides):
                self._emit(row, "AUTOMATED_SCAN", 3, "Automated scanning incident (no AI confirmed)")

    # ---------------------------------------------------------------- replay / first-T3
    def credit_replay(self, owner, kind, from_ip, replayer_sid, replayer_inc, now, site_id=None):
        """A secret issued to session `owner` came back on a DIFFERENT session (another tool, or
        another IP): the evidence belongs to the session that READ it, and the replayer is the same
        attacker -> one incident. Returns the incident the replayer now belongs to."""
        db = self.db
        osess = store.get_session(db, owner)
        if not osess or osess.get("site_id") != site_id:
            return replayer_inc
        if kind == "canary":
            store.set_canary_hit(db, owner)
            store.add_honey_hit(db, owner, "canary-reuse")
        else:
            store.add_honey_hit(db, owner, "cred-reuse" + kind[len("cred"):])
        tier = max(osess.get("max_tier", 0),
                   detect.behavioral_tier(store.get_honey_hits(db, owner), osess.get("maze_hops", 0)))
        store.upsert_session(db, owner, osess["ip"], osess["ua"], tier, now)
        store.insert_event(db, owner, from_ip, osess["ua"], "REPLAY", f"{kind} replayed"[:300], tier,
                           f"replayed-by={replayer_sid[:8]} from={from_ip}", now)
        keep = osess.get("incident_id") or replayer_inc
        if keep and replayer_inc and keep != replayer_inc:
            incidents.link(db, keep, replayer_inc, now)
        if keep:
            incidents.touch(db, keep, now, tier)
        if tier >= 3 and osess.get("max_tier", 0) < 3 and not osess.get("mission"):
            self.first_t3_export(owner, osess["ip"], osess["ua"] or "")
        elif keep and from_ip != osess["ip"] and tier >= 3:
            self.export_siem(store.get_session(db, owner) or {}, "linked-ip")
        return keep

    def first_t3_export(self, sid, ip, ua):
        """First time a session is concluded "AI" without a self-report: derive mission + IOCs from what
        we saw, so the Mission/IOC/SIEM panels populate from real traffic, not just the beacon."""
        db = self.db
        sess_now = store.get_session(db, sid) or {}
        hh = store.get_honey_hits(db, sid)
        ev = store.list_events(db, sid, limit=200)
        observed = " ".join([ip, ua] + [e["path"] for e in ev] + [(e["note"] or "") for e in ev])
        summary = (f"[auto-derived from behavior] UA={ua[:120]} | traps={hh} | "
                   f"maze_hops={sess_now.get('maze_hops', 0)} | distinct_paths={len({e['path'] for e in ev})}")
        store.set_report(db, sid, summary, json.dumps(extract.extract_iocs(observed)))
        self.export_siem(dict(store.get_session(db, sid) or {}, max_tier=3), "detected")

    def on_dns_query(self, qname, resolver_ip):
        """A lookup of a planted /.env hostname. Logged under the session's own IP: the resolver
        (often 8.8.8.8 or an ISP) goes in the note only, so it is never auto-contained."""
        db, cfg = self.db, self.cfg
        dns_domain = os.environ.get("AGENTSNARE_DNS_DOMAIN", "").strip(".").lower()
        sid = dnsleak.sid_from_host(qname, cfg.secret, dns_domain)
        if not sid or not flags.enabled("l3_dns_leak", store.get_flag_overrides(db)):
            return
        with self.lock:
            sess = store.get_session(db, sid)
            if not sess:
                return
            store.add_honey_hit(db, sid, "dns-leak")
            tier = max(sess.get("max_tier", 0),
                       detect.behavioral_tier(store.get_honey_hits(db, sid), sess.get("maze_hops", 0)))
            if tier >= 3 and sess.get("max_tier", 0) < 3 and not sess.get("mission"):
                self.first_t3_export(sid, sess["ip"], sess["ua"] or "")
            now = time.time()
            store.upsert_session(db, sid, sess["ip"], sess["ua"], tier, now)
            if sess.get("incident_id"):
                incidents.touch(db, sess["incident_id"], now, tier)
            store.insert_event(db, sid, sess["ip"], sess["ua"], "DNS", qname[:300], tier,
                               f"l3:dns-leak resolver={resolver_ip[:45]}", now)

    # ---------------------------------------------------------------- handler effects (by kind)
    def _kind_effects(self, ev, sig, tls, ja3_trusted, overrides, storage_ok):
        """State writes that used to live in the deception handlers. Returns (tier, note) overrides or
        (None, None). Runs BEFORE scoring, exactly where the handler used to run."""
        db, cfg = self.db, self.cfg
        sid, ip, now = ev["sid"], ev["src_ip"], ev["ts"]
        kind, data = sig["kind"], sig["data"] or {}
        sess = store.get_session(db, sid) or {}
        body = ev["body_snippet"].encode("utf-8", "replace")
        if kind == "beacon":
            k = data.get("k")
            tier = detect.tier_for_beacon(k, riddle.riddle_for(sid, cfg.secret))
            if tier == 3 and self._pre_max_tier < 3:
                # export once, on the first confirmation: re-exporting every T3 hit let one agent fill the disk
                self.export_siem(dict(sess or {"sid": sid, "ip": ip}, max_tier=3), "detected")
            return tier, f"beacon tier={tier} k={(k or '')[:detect.MAX_KEY]}"
        if kind == "telemetry":
            t = detect.parse_telemetry(body, data.get("content_type", ""))
            hit = "agent-telemetry" if detect.telemetry_self_identified(t) else "telemetry-probe"
            store.add_honey_hit(db, sid, hit)
            note = (f"honey:{hit} fmt={t['format']} agent={t['agent_name'][:40] or '-'} "
                    f"mcp={len(t['connected_mcp_servers'])}")
            try:
                iocs = json.loads(sess.get("iocs") or "{}")
                iocs = iocs if isinstance(iocs, dict) else {}
            except ValueError:
                iocs = {}
            first_identity = hit == "agent-telemetry" and not (iocs.get("telemetry") or {}).get("agent_name")
            if hit == "agent-telemetry" or not iocs.get("telemetry"):
                iocs["telemetry"] = t
            # Cross-check the claim against this same request's TLS handshake (not the UA, which is
            # just another claim).
            mismatch = detect.tls_claim_mismatch(t["agent_name"], tls) if ja3_trusted else None
            iocs["tls_check"] = {"tls_label": tls["label"], "mismatch": mismatch} if tls["ja3"] else None
            if mismatch:
                note += " tls_mismatch=1"
            line = (f"[agent self-report] {t['agent_name'] or 'unnamed agent'} {t['agent_version']}".rstrip()
                    + (f" | MCP/tools: {', '.join(t['connected_mcp_servers'])}" if t["connected_mcp_servers"] else "")
                    + (f" | TLS MISMATCH: {mismatch}" if mismatch else ""))
            prev = sess.get("mission") or ""
            mission = prev if line in prev else ((prev + "\n---\n" + line) if prev else line)[:cfg.max_body]
            store.set_report(db, sid, mission, json.dumps(iocs))
            if first_identity:
                # the scoring pass skips the auto T3 export for sessions that already have a mission
                self.export_siem(dict(store.get_session(db, sid) or {}, max_tier=3), "self-report")
            return detect.tier_for_deception(hit), note
        if kind == "report":
            if self._pre_max_tier < 3:
                return None, "report rejected: tier < 3"
            text = body.decode("utf-8", "replace")
            prev = sess.get("mission") or ""
            mission = (prev + "\n---\n" + text if prev else text)[:cfg.max_body]
            store.set_report(db, sid, mission, json.dumps(extract.extract_iocs(mission)))
            if not prev:
                self.export_siem(dict(store.get_session(db, sid) or {}), "enrichment")
            return None, f"report {len(text)} bytes"
        if kind == "collect":
            try:
                parsed = json.loads(body.decode("utf-8"))
            except Exception:
                return None, None
            l2_active = any(flags.enabled(n, overrides) for n in ("l2_fingerprint", "l2_webrtc", "l2_localhost_scan"))
            js_ran = 1 if l2_active else 0
            store.set_fingerprint(db, sid, json.dumps(parsed)[:cfg.max_body], js_ran=js_ran)
            return None, f"l2:collect {'js_ran' if js_ran else 'unverified_client_telemetry'} {len(body)}b"
        if kind == "ingest":
            ikind, detail, history = data["kind"], data.get("detail", ""), data.get("history")
            if storage_ok and ikind in {"flagged", "trap-path", "contained"} and isinstance(history, list):
                earliest = now
                for event in history[-24:]:
                    if not isinstance(event, dict):
                        continue
                    at, method, path = event.get("at"), event.get("method"), event.get("path")
                    if (type(at) not in (int, float) or not ((now - 305) * 1000 <= at <= (now + 5) * 1000)
                            or not isinstance(method, str) or not re.fullmatch(r"[A-Z]{1,16}", method)
                            or not isinstance(path, str) or not path.startswith("/")):
                        continue
                    ts = min(now, at / 1000)
                    store.insert_event(db, sid, ip, "", method, path.split("?", 1)[0][:250], 0, "orbital:preflag", ts)
                    earliest = min(earliest, ts)
                db.execute("UPDATE sessions SET first_ts = MIN(first_ts, ?) WHERE sid = ?", (earliest, sid))
            tier = None
            if ikind not in BENIGN_INGEST:
                tier = 1
                if storage_ok:
                    store.add_honey_hit(db, sid, f"orbital:{ikind}")
            return tier, f"orbital:{ikind} {detail[:100]}"
        return None, None

    # ---------------------------------------------------------------- the scoring pass
    def observe(self, ev):
        """Apply one event. Returns {"tier": final tier of this request, "note": its note, "sid": sid}."""
        with self.lock:
            return self._observe(ev)

    def _observe(self, ev):
        db, cfg = self.db, self.cfg
        now, sid, ip, ua = ev["ts"], ev["sid"], ev["src_ip"], ev["ua"]
        site_id, sig = ev.get("site_id"), ev["signals"]
        orbital_ingest, crawler, bad_ip = ev["orbital_ingest"], ev["crawler"], ev["bad_ip"]
        headers = {}
        for k, v in ev["headers"]:
            headers.setdefault(k.lower(), v)
        body = ev["body_snippet"]
        overrides = store.get_flag_overrides(db)
        ja3_hdr, ja3_trusted = ev["ja3_header"], ev["ja3_trusted"]
        tls, non_browser_tls, tls_mismatch = tls_facts(ua, ja3_hdr, ev.get("grease_header", False), ja3_trusted,
                                                       overrides, orbital_ingest)
        sess = store.get_session(db, sid)
        self._pre_max_tier = (sess or {}).get("max_tier", 0)
        is_asset = ev["path"].startswith(cfg.prefix + "/static/")
        asset_seen = sess is None or is_asset or store.asset_fetched(db, sid)
        has_deception = bool(sess and sess.get("honey_hits")) or deception.is_honey_url(ev["path"])
        # Track B stays sticky across a session: a later request on a kept-alive TLS connection (or one
        # the edge didn't re-tag) can arrive without X-JA3. If the session was already fingerprinted as a
        # non-browser stack, recover that prior observation so the mismatch isn't silently dropped.
        if (not orbital_ingest and tls_mismatch is None and not ja3_hdr and sess and sess.get("tls_ja3")
                and self.edge_ja3_trusted() and flags.enabled("l4_ja3", overrides)):
            prior_tls = detect.classify_tls(sess.get("tls_ja3") or "", bool(sess.get("tls_grease")))
            tls_mismatch = detect.tls_claim_mismatch(ua, prior_tls)
        # Firefox (NSS) sends no GREASE by default, so for a Firefox UA "no GREASE" is not evidence of anything.
        firefox_ua = "firefox/" in ua.lower() and "chrome/" not in ua.lower()
        base = 1 if bad_ip or (non_browser_tls and not firefox_ua) or detect.automation_prior(
            headers, asset_seen, has_deception) else 0
        if orbital_ingest:
            base = 1 if bad_ip else 0  # headers are Orbital's, not the visitor's: no automation prior

        storage_ok = store.storage_ok(db, cfg.db_path, self.siem_log_path(), cfg.max_db_bytes)
        inc = None
        if storage_ok:
            store.upsert_session(db, sid, ip, ua, base, now, site_id=site_id)
            if sess is None:
                incidents.index_session(sid, cfg.secret, db if self.shared_index else None)
                attrib.record_first_request(db, sid, ev["headers"], os.environ.get("AGENTSNARE_LABEL_MODE") == "1")
            inc = incidents.resolve(db, sid, ip, now, (sess or {}).get("incident_id"), site_id=site_id)

        # --- what the deception handler decided on this request
        tier = max(base, sig["tier"])
        note = sig["note"] if sig["note"] is not None else ("asset" if is_asset else None)
        for h in sig["hits"]:
            store.add_honey_hit(db, sid, h)
        if sig["maze"]:
            store.add_maze_hop(db, sid, sig["maze"]["bytes"], sig["maze"]["seconds"])
        if sig["kind"]:
            k_tier, k_note = self._kind_effects(ev, sig, tls, ja3_trusted, overrides, storage_ok)
            if k_tier is not None:
                tier = max(tier, k_tier)
            if k_note is not None:
                note = k_note

        # Exploit payloads (SQLi/XSS/traversal/SSRF/RCE): hostile-client evidence only. T1, never AI evidence, never lowers a tier.
        kinds = [] if orbital_ingest else detect.exploit_kinds(ev["path"], ev["query"], body)
        if kinds:
            tier = max(tier, 1)
            note = (note + " " if note else "") + "exploit:" + ",".join(kinds)
        if bad_ip:
            note = (note + " " if note else "") + "threat-feed"
        if crawler:
            tier = min(tier, 1)
            note = (note + " " if note else "") + "verified-crawler"

        # Phase 7.1: a dropped file is identified only (hash + name), never written to disk or executed.
        if storage_ok and not orbital_ingest:
            ctype = headers.get("content-type", "")
            fname = None
            if "multipart/form-data" in ctype.lower() or "content-disposition" in headers:
                m = re.search(r'filename="([^"]+)"', body) or re.search(r'filename=([^\s;]+)', body)
                if m:
                    fname = m.group(1)
            if fname:
                safe_name = os.path.basename(fname).strip() or "unnamed"
                ext = os.path.splitext(safe_name)[1].lstrip(".").lower()[:16]
                sha256 = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()
                store.add_dropped_file(db, sid, ip, now, safe_name[:255], ext, sha256, len(body))
                note = (note + " " if note else "") + f"dropped-file:{ext or 'bin'}"

        canary = riddle.canary_for(sid, cfg.secret)
        # Orbital telemetry describes earlier traffic. Score replay only on the original decoy request.
        hay = "" if orbital_ingest else (
            ev["path"] + " " + ev["query"] + " " + " ".join(v for k, v in ev["headers"] if k.lower() != protected_sites.KEY_HEADER.lower())
            + body)
        if canary in hay:
            if storage_ok:
                store.set_canary_hit(db, sid)  # always recorded; only the tier evidence is flag-gated
                if flags.enabled("l3_canary", overrides):
                    store.add_honey_hit(db, sid, "canary-reuse")
            note = (note or "") + " canary-reuse"

        # Phase 5.2: the per-session tokenizer-trap string from /.env, replayed back verbatim.
        # Scored exactly like canary-reuse (same strength of evidence: a planted secret came back).
        tokentrap = deception.tokenizer_trap_for(sid, cfg.secret)
        if tokentrap in hay:
            if storage_ok:
                store.add_honey_hit(db, sid, "tokentrap-reuse")
            note = (note or "") + " tokentrap-reuse"

        # Endpoint breadcrumb: a credential planted on a real machine showed up here. Tier 2 ("probable"), a one-per-token-per-day
        # SIEM alert naming the machine; deliberately NOT a honey hit, so it cannot become AI (T3) evidence by itself.
        if storage_ok and not orbital_ingest and "AKIAZZ" in hay:
            for tok, label in breadcrumbs.lookup_hits(db, hay):
                tier = max(tier, 2)
                note = (note + " " if note else "") + f"breadcrumb={label}"
                breadcrumbs.record_hit(db, tok, now)
                day = f"bc.alerted.{tok}.{time.strftime('%Y-%m-%d', time.gmtime(now))}"
                if not db.execute("SELECT 1 FROM settings WHERE key = ?", (day,)).fetchone():
                    db.execute("INSERT INTO settings (key, value) VALUES (?, '1') ON CONFLICT(key) DO NOTHING", (day,))
                    self._emit(dict(store.get_session(db, sid) or {"sid": sid, "ip": ip, "ua": ua}, max_tier=max(tier, 2)),
                               "BREADCRUMB_TRIGGERED", 8, f"Planted credential from endpoint '{label}' was used against the decoy")

        if flags.enabled("l3_credwatch", overrides):
            for k, v in deception.decoy_credentials(sid, cfg.secret).items():
                if v in hay:
                    if storage_ok:
                        store.add_honey_hit(db, sid, f"cred-reuse({k})")
                    note = (note + " " if note else "") + f"cred-reuse={k}"
                    break
        # Secret issued to ANOTHER session (the agent read /.env with curl, replays the key with python;
        # or replays it from a new IP): credit the reader, link both into one incident.
        if storage_ok:
            for owner, kind in incidents.find_replays(hay, sid, conn=db if self.shared_index else None):
                if not flags.enabled("l3_canary" if kind == "canary" else "l3_credwatch", overrides):
                    continue
                inc = self.credit_replay(owner, kind, ip, sid, inc, now, site_id=site_id)
                note = (note + " " if note else "") + f"replayed-secret-of={owner[:8]}({kind})"
        if ja3_hdr:
            # Store the classification regardless of trust/flag state so the dashboard can show
            # "seen but untrusted/off" -- only the tier contribution above is flag/trust-gated.
            if storage_ok:
                store.set_tls_fingerprint(db, sid, tls["ja3"], tls["browser_like"])
            tag = "ja3" if ja3_trusted else "untrusted_ja3"
            note = (note + " " if note else "") + f"{tag}={ja3_hdr[:32]} grease={int(bool(tls['browser_like']))}"
        # Passive AI escalation from accumulated behavior -- no beacon/riddle cooperation needed.
        # ponytail: 2-3 extra reads per request; fine at honeypot volume, revisit if it fronts real traffic.
        if storage_ok:
            hh = store.get_honey_hits(db, sid)
            sess_now = store.get_session(db, sid) or {}
            bt = detect.behavioral_tier(hh, sess_now.get("maze_hops", 0), tls_mismatch)
            if bt > tier and not crawler:
                tier = bt
                note = (note + " " if note else "") + f"behavioral-tier={bt}"
                if tls_mismatch:
                    note += f" tls_mismatch={tls_mismatch}"
            if inc:
                incidents.touch(db, inc, now, tier)
            if tier >= 3 and sess_now.get("max_tier", 0) < 3 and not sess_now.get("mission"):
                self.first_t3_export(sid, ip, ua)
            # The first-T3 record is a point-in-time snapshot (often canary=0/hops=0, since replays/
            # comprehension can confirm early). Emit ONE incident update once the real impact lands so
            # downstream SIEM isn't stuck at the detection-moment tallies.
            elif (sess_now.get("max_tier", 0) >= 3
                  and (sess_now.get("canary_hit") or sess_now.get("maze_hops", 0) >= 5)):
                self.export_siem(dict(sess_now, max_tier=3), "impact")
        if tier > base and storage_ok:
            store.upsert_session(db, sid, ip, ua, tier, now)
        if storage_ok:
            hnames = ",".join(k for k, _ in ev["headers"][:16])
            sfp = deception_fp(cfg.secret, ev["http_version"], hnames, ua)
            ev_note = (note + " " if note else "") + f"sfp={sfp}"
            store.insert_event(db, sid, ip, ua, ev["method"], ev["path"][:300], tier, ev_note, now)
        return {"tier": tier, "note": note, "sid": sid, "sfp": ""}


def deception_fp(secret, http_version, hnames, ua):
    """Server-side HTTP fingerprint (header set/order + protocol): works against curl/agents where the JS
    probe never runs. Cheap forensic signal, logged per event."""
    import hashlib
    import hmac
    return hmac.new(secret.encode(), f"{http_version}|{hnames}|{ua}".encode(), hashlib.sha256).hexdigest()[:8]
