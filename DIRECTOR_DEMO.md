# AgentSnare director demo

## Prepare

Use a fresh PowerShell session in the lab checkout with the Python dependencies installed. Start a loopback dashboard with synthetic records and separate authentication state.

    $demoDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agentsnare-demo-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $demoDir | Out-Null
    $env:AGENTSNARE_DB = Join-Path $demoDir "demo.db"
    $env:AGENTSNARE_AUTH_FILE = Join-Path $demoDir "admin_auth.json"
    $env:AGENTSNARE_MFA_KEY_FILE = Join-Path $demoDir ".mfa_key"
    $env:AGENTSNARE_HONEYPOT_URL = "http://127.0.0.1:1"
    $env:AGENTSNARE_SECRET = [guid]::NewGuid().ToString("N")
    python -m scripts.director_demo $env:AGENTSNARE_DB
    python -m uvicorn server:app --app-dir dashboard-react --host 127.0.0.1 --port 8511

Open http://127.0.0.1:8511/, enroll a demo administrator and choose Skip in the AI Analyst setup.

## Five-minute walkthrough

| Time | Show | Say |
| --- | --- | --- |
| 0:00 | Overview | "AgentSnare helps an analyst see what automated visitors did against decoy assets. Today's dashboard contains synthetic evidence." |
| 0:45 | Incidents and session timeline | "Expand the example incident on Overview, then open Reports and choose Replay. The timeline shows how an analyst can trace the activity and its recorded severity." |
| 1:45 | AI Analyst | "Built-in templates summarize the incident and suggest follow-up. Ask 'show AI agents from the last day' to narrow the evidence." |
| 2:45 | AI Attribution | "The software family is an estimate. Field accuracy depends on validation against labelled data." |
| 3:30 | Reports | "The timeline and executive report give operations and management a common record. The ATT&CK table shades the techniques observed more frequently." |
| 4:30 | Close | "The separate VM exercise will validate what gets captured over the deployed network path." |

To rehearse with an installed Microsoft Edge and Python Playwright, run the browser check in the project root. It opens a temporary loopback dashboard, uses disposable credentials and writes marked screenshots plus the sample report.

    python -m scripts.rehearse_director ./demo-evidence

Confirm the incident and report load before presenting. If the dashboard is unavailable, use a PDF exported during rehearsal and keep the synthetic-data disclosure. Stop the dashboard with Ctrl+C after the demo.
