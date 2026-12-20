# Install, operate, upgrade and retain data

## Install on Windows

Use the Python and Node prerequisites in the [README](README.md#5-installation). From the checkout, install the Python and Orbital dependencies.

    python -m venv .venv
    .venv/Scripts/python.exe -m pip install -r requirements.txt
    npm --prefix orbital-systems ci

Use the checked-in UI bundles or rebuild the dashboard with npm --prefix dashboard-pro ci and npm --prefix dashboard-pro run build. Build Orbital in its own directory when its frontend changes or its bundle is missing.

Set persistent AGENTSNARE_SECRET and AGENTSNARE_INGEST_TOKEN values in the service environment. Set AGENTSNARE_DB to an absolute database path if you keep state outside the checkout. Start with ./run.ps1. On the first local dashboard visit, enroll an administrator and confirm TOTP. The default dashboard is at http://127.0.0.1:8501/. The default Orbital entry uses port 4001. See the README for certificate setup and TLS modes. For a loopback-only launch without certificates, set AGENTSNARE_JA3_PROXY=0 and AGENTSNARE_TLS=off before running the launcher. Orbital then listens at http://127.0.0.1:4002/.

## Operations

- Keep the dashboard and direct honeypot listener on loopback by default. Publish the perimeter listener and verify bind addresses and proxy trust against the intended topology.
- Check the Orbital page and dashboard after startup. Sign in and confirm telemetry from an ordinary page visit. In Integrations, review delivery metrics and use the test action for configured outputs.
- Keep label mode off outside attribution collection. For the analyst, select Skip to use the built-in templates, or review the displayed data destination and token allowance before enabling a provider.
- Back up the persistent secret and dashboard auth state, including its MFA key. Changing the application secret can affect the encrypted provider and integration credentials and the generated decoy values.

## Decoy rotation

New browser sessions receive a profile determined by the sensor and its UTC rotation window. Set AGENTSNARE_DECOY_ROTATION_HOURS to an integer number of hours (24 by default or 0 to disable scheduled assignment). Give each split sensor a stable AGENTSNARE_SENSOR_ID. The profile stays with the signed session across the window boundary and when a browser changes sensors. Clients without a browser session keep the existing IP and fingerprint grouping and stable decoy paths.

## Upgrade and rollback

1. Record the revision, configuration and topology. Stop writers during the maintenance window.
2. Take a consistent SQLite backup using SQLite's backup API. Use the established backup and restore procedure for Postgres deployments. Back up authentication state and secret references alongside the database.
3. Install the new revision and dependencies in a separate checkout. Test with a restored copy of the database before upgrading the deployment. Verify login, recent incidents, analyst templates and SIEM delivery.
4. If the upgrade fails, stop the new processes and restore the previous revision, dependencies, settings and pre-upgrade database together. Preserve post-upgrade evidence separately before rollback.

## Data retention

The database stores events and incidents, including source IPs, paths, user agents and analyst-visible evidence. Backups, forwarded SIEM events and downloaded reports are separate copies.

The local SIEM log rotates by size. AGENTSNARE_MAX_SIEM_BYTES defaults to 50 MiB and the writer keeps one rotated file. This release has no time-based dashboard purge for incident history. Record the retention duration and owner for each destination in the deployment policy. Plan archival or disposal in a maintenance window after verifying the backup. Include the rotated log, exports, SIEM and backups when applying expiry. Preserve evidence under an active investigation or hold.
