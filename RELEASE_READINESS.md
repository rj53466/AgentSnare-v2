# Release readiness

The branch is ready for a local product demonstration. Production acceptance still depends on evidence from the deployed environment.

| Area | Verified locally |
| --- | --- |
| Launcher | The standard Windows launcher starts the dashboard, Orbital, and honeypot in loopback-only mode without certificates when the public proxy is disabled. All three returned HTTP 200. |
| Dashboard | TypeScript check, production build, and an Edge rehearsal covering first-time MFA, incident review, template analyst, attribution, replay, and the PDF download. The rehearsal uses synthetic data and disposable credentials. |
| Detection | Three portal profiles passed the public content guard across 120 routes each. The tests verified that the chosen profile stays fixed when the schedule advances. The latest false-positive harness recorded 0/40 benign sessions flagged, 5/60 non-AI sessions at T2 or higher, and 0/60 at T3. |
| Analyst | Offline and mock-provider regression tests passed. A real loopback Ollama run with Qwen 2.5 0.5B verified the summary path, filtered queries, and token accounting using only synthetic data. |
| Attribution | The trainer and its read-only label coverage check passed against a synthetic chronological split. Field accuracy has yet to be measured. |
| Integrations and storage | Local output transports, event equivalence, and PostgreSQL SQL parsing passed. Live Postgres was skipped in this run because no test DSN was configured. |
| Scans | pip-audit and production npm audits reported zero known vulnerabilities. Bandit reported zero medium or high findings in the scanned Python source. |

## Deployment acceptance

- Collect labelled sessions and evaluate a later batch separately before publishing attribution accuracy figures.
- Verify the real deployment from a separate machine, including TLS, the network path to the honeypot, and delivery to the chosen SIEM.
- Exercise any selected hosted analyst providers with approved accounts. ChatGPT sign-in remains dependent on supported access.
- Obtain privacy review and client consent before intelligence sharing. Agree on audit scope and obtain deployment sign-off.

For the review, use the [director walkthrough](DIRECTOR_DEMO.md) and the [investor brief](INVESTOR_BRIEF.md).
