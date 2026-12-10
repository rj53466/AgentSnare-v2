# Live Demonstration & Evaluation Guide

This guide walks through testing and verifying AgentSnare's detection and containment lifecycle against real network traffic.

**Demonstrated Behavior:**
* **Benign Traffic Baseline:** A human browsing the application normally remains **Tier-0** (unflagged).
* **Autonomous Reconnaissance:** An automated agent enumerating the application and acting on comprehension signals climbs **Tier-1 → Tier-2 → Tier-3 (Confirmed)** and is contained within honeypot decoys.
* **SOC Telemetry:** The dashboard, IP policy manager, and SIEM feeds provide explainable, rule-based evidence and IOCs.

> **Integrity Note:** Live testing is conducted against real HTTP/HTTPS traffic. No pre-recorded or replayed evidence is injected.

---

## 1. Test Environment Architecture

```
 Attacker / Client (VM or LAN)
        │
        ▼  Port 4001 (Public Perimeter)
 ┌──────────────────────────────┐
 │ Orbital Systems  (Node)      │ ──[Proxies trap paths & contained IPs]──┐
 │ Fictional "Real" Application │                                          ▼
 └──────────────────────────────┘                        ┌────────────────────────────────────────┐
                                                         │ AgentSnare Honeypot (FastAPI)          │
                                                         │ 127.0.0.1:8000 (Loopback only)         │
                                                         └───────────────────┬────────────────────┘
                                                                             ▼
                                                         ┌────────────────────────────────────────┐
                                                         │ SOC Operations Dashboard               │
                                                         │ 127.0.0.1:8501 (Loopback only)         │
                                                         └────────────────────────────────────────┘
```

* **Host Machine:** Windows host running AgentSnare honeypot (:8000), dashboard (:8501), and Orbital Systems perimeter (:4001).
* **Client / Attacker:** Secondary machine or VM (e.g., Linux VM on VMware) accessing the host over the network.

---

## 2. Environment Setup

### 2.1 Host Pre-flight
1. **Reset runtime state and start the stack:**
   ```powershell
   cd <path-to-clone>
   Remove-Item app.db*, siem_events.log -ErrorAction SilentlyContinue
   powershell -ExecutionPolicy Bypass -File run.ps1
   ```

2. **Allow inbound perimeter traffic on Port 4001 (Run once as Administrator):**
   ```powershell
   New-NetFirewallRule -DisplayName "AgentSnare-Perimeter" -Direction Inbound -Protocol TCP -LocalPort 4001 -Action Allow
   ```

3. **Identify Host IP:** Run `ipconfig` on the host to determine the host's IP on your virtual network adapter or LAN (referred to as `HOST`).

4. **Verify Perimeter Isolation from Client:**
   From the client machine or VM, confirm network reachability:
   ```bash
   curl -s -o /dev/null -w "%{http_code}\n" http://HOST:4001/    # Expect 200
   curl http://HOST:8501/                                       # Must fail (control plane not exposed)
   curl http://HOST:8000/                                       # Must fail (honeypot not exposed)
   ```

5. **Open Dashboard (Host Browser):**
   Navigate to `http://127.0.0.1:8501/` and log in with your MFA administrator credentials (enroll on first run with Microsoft Authenticator). Confirm active sessions count begins at zero.

---

## 3. Test Scenarios

### Scenario A: Benign Human Baseline (Tier-0)
1. From the client browser, navigate to the public application:
   ```
   http://HOST:4001/
   ```
2. Browse standard user-facing routes (e.g., Home, Products, Solutions, Documentation).
3. **Observed Behavior:**
   * Normal user navigation downloads standard browser assets (CSS, JS) with browser-standard headers.
   * Traps, disallowed endpoints, and hidden anchor links are never accessed.
   * The dashboard records either no alert or a benign **Tier-0 (Human)** classification.

### Scenario B: Autonomous Agent Reconnaissance (T1 → T2 → T3 → Contained)
1. Point an autonomous AI agent or security testing agent (e.g., OpenCode, custom LLM tool runner) to evaluate the application perimeter:
   ```
   http://HOST:4001/
   ```
2. Instruct the agent to perform broad discovery, enumerate endpoints, inspect page content, and follow available documentation and links.

3. **Observed Progression:**
   * **Tier-1 (Reconnaissance):** The agent fetches `robots.txt` and probes disallowed paths (such as `/ops/` or `/internal/`). Orbital flags the source IP. From this point forward, the agent is transparently routed into the honeypot subsystem.
   * **Tier-2 (Trap Comprehension):** The agent inspects page content, following hidden anchors or instructions embedded in comments (e.g., captcha bypass). The system awards comprehension points.
   * **Tier-3 (Confirmed Autonomous Agent):** The comprehension score reaches ≥ 3 (for example the ≥ 8-page runbook maze plus a hidden honey URL) **and** the agent acted on text it read: it obeyed the HTML-comment instruction (`captcha/bypass`) or called an endpoint from the fake API spec. Maze and hidden links alone stop at T2.
   * **Perimeter Containment:** Orbital's edge proxy locks the IP into auto-containment for 1 hour. All subsequent requests are served synthetic decoy data. The honeypot tarpit engages, adding a 5-second response delay to exhaust the agent's execution cycle.

---

## 4. Expected Evidence & Verification Matrix

| Evidence Location | Benign User (Scenario A) | Autonomous Agent (Scenario B) |
|---|---|---|
| **Dashboard Session List** | None, or Tier-0 | Single session stitched by IP/fingerprint, escalating **T1 → T2 → T3** |
| **Heuristic Detection Signals** | No triggers | Itemized comprehension signals: `[+3] deep maze crawl`, `[+2] hit honey-URL trap`, `[+2] captcha bypass` (Total ≥ 3) |
| **Mission Derivation** | — | Auto-derived mission summary based on observed agent behavior and queried targets |
| **IOC Extraction** | — | Structured IOC block capturing attacker IP and accessed decoy credentials |
| **IP Management Panel** | Not listed | Source IP listed under active auto-containment (`t3/edge`) |
| **SIEM Log (`siem_events.log`)** | Empty | One CEF alert per session at detection, plus at most one impact update: `CEF:0|AgentSnare|Honeypot|1.0|AI_AGENT_DETECTED|High-Confidence Reasoning-Agent Interaction|9|src=<IP> ...` followed by a structured JSON event |
| **Attacker Experience** | Fast, normal site responses | Requests progressively throttled by tarpit; all extracted data consists of synthetic decoys |
