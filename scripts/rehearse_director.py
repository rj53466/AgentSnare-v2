"""Rehearse the director demo in Edge with an isolated synthetic dashboard."""
import argparse
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import pyotp
from playwright.sync_api import expect, sync_playwright


def available_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_for_dashboard(url, server):
    deadline = time.monotonic() + 20
    while server.poll() is None and time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.15)
    raise RuntimeError("The test dashboard did not start")


def walk_through(url, evidence, browser_channel):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=browser_channel)
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.set_default_timeout(8000)
        page.goto(url)
        password = secrets.token_urlsafe(24)
        page.locator('form input[type="text"]').first.fill("rehearsal")
        page.locator('input[type="password"]').fill(password)
        with page.expect_response(lambda r: r.url.endswith("/api/auth/mfa/setup")) as setup:
            page.get_by_role("button", name="Generate MFA Enrollment").click()
        if not setup.value.ok:
            raise RuntimeError(f"MFA enrollment failed ({setup.value.status})")
        totp = pyotp.TOTP(setup.value.json()["secret"])
        page.get_by_role("button", name="Done! Proceed to Login").click()
        page.get_by_placeholder("Username").fill("rehearsal")
        page.locator('input[type="password"]').fill(password)
        remaining = totp.interval - time.time() % totp.interval
        if remaining < 3:
            time.sleep(remaining + 0.2)
        page.get_by_placeholder("000 000").fill(totp.now())
        page.get_by_role("button", name="Unlock Deception Console").click()
        expect(page.get_by_role("heading", name="Overview", exact=True)).to_be_visible()
        expect(page.get_by_text("203.0.113.7", exact=True).first).to_be_visible()
        save_screen(page, evidence / "overview.png")

        page.get_by_role("button", name="AI Analyst", exact=True).click()
        page.get_by_role("button", name="Skip", exact=False).click()
        page.get_by_label("Incident").select_option("director-demo")
        page.get_by_role("button", name="Summarise", exact=True).click()
        expect(page.get_by_text("Source: template")).to_be_visible()
        page.get_by_label("Question").fill("show AI agents from the last day")
        page.get_by_role("button", name="Ask", exact=True).click()
        expect(page.get_by_text("filter by rules:", exact=False)).to_be_visible()
        save_screen(page, evidence / "analyst.png")

        page.get_by_role("button", name="AI Attribution", exact=True).click()
        expect(page.get_by_text("An estimate, never a certainty.", exact=False)).to_be_visible()
        expect(page.get_by_role("cell", name="203.0.113.7")).to_be_visible()

        page.get_by_role("button", name="Reports", exact=True).click()
        page.get_by_role("button", name="Replay", exact=False).click()
        play = page.get_by_role("button", name="Play", exact=True)
        expect(play).to_be_enabled()
        play.click()
        expect(page.get_by_text("GET /api/admin/keys", exact=False)).to_be_visible(timeout=8000)
        save_screen(page, evidence / "replay.png")
        with page.expect_download() as pdf:
            page.get_by_role("link", name="Download PDF").click()
        pdf.value.save_as(evidence / "synthetic-executive-report.pdf")
        assert (evidence / "synthetic-executive-report.pdf").read_bytes().startswith(b"%PDF")
        assert not errors, errors
        browser.close()


def save_screen(page, path):
    label = page.evaluate_handle("""() => {
      const label = document.createElement('div');
      label.textContent = 'Synthetic demonstration data';
      label.setAttribute('style', 'position:fixed;right:16px;bottom:16px;z-index:10000;background:#0b1426;color:white;padding:8px 12px;border-radius:6px;font:13px system-ui');
      document.body.append(label);
      return label;
    }""")
    try:
        page.screenshot(path=str(path), animations="disabled")
    finally:
        label.evaluate("node => node.remove()")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--browser", default="msedge", help="Installed Playwright Chromium channel")
    args = parser.parse_args()
    args.evidence.mkdir(parents=True, exist_ok=True)
    repo = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="agentsnare-rehearsal-") as work:
        work = Path(work)
        env = {**os.environ, "AGENTSNARE_DB": str(work / "demo.db"),
               "AGENTSNARE_AUTH_FILE": str(work / "auth.json"), "AGENTSNARE_MFA_KEY_FILE": str(work / ".mfa_key"),
               "AGENTSNARE_SECRET": secrets.token_hex(32), "AGENTSNARE_HONEYPOT_URL": "http://127.0.0.1:1"}
        subprocess.run([sys.executable, "-m", "scripts.director_demo", env["AGENTSNARE_DB"]],
                       cwd=repo, env=env, check=True)
        port = available_port()
        url = f"http://127.0.0.1:{port}/"
        with (work / "uvicorn.log").open("w+", encoding="utf-8") as log:
            server = subprocess.Popen([sys.executable, "-m", "uvicorn", "server:app", "--app-dir",
                                       "dashboard-react", "--host", "127.0.0.1", "--port", str(port)],
                                      cwd=repo, env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                wait_for_dashboard(url, server)
                walk_through(url, args.evidence, args.browser)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
    print("Rehearsal passed: MFA, overview, analyst, attribution, replay, and PDF.")


if __name__ == "__main__":
    main()
