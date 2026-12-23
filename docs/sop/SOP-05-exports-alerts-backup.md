# SOP-05: Exports, email alerts and backup

**Who:** ISSO (exports), system administrator (alerts, backup).

## A. Export the POAM for an authorization package

```powershell
.venv\Scripts\python -m poam export --csv exports\poam.csv --oscal exports\poam.oscal.json
```

| File | Use |
|---|---|
| `poam.csv` | Opens in Excel or LibreOffice. Contains every field of the original project's export plus status dates, source, scope and how the control was mapped. |
| `poam.oscal.json` | NIST OSCAL 1.1.2 Plan of Action and Milestones. Import into OSCAL-aware GRC tools. Each POAM becomes one observation, one risk and one POAM item. Identifiers stay the same between exports. |

The same two files can be downloaded from a running dashboard at `/api/export.csv` and `/api/export.oscal.json`.

Set `POAM_SYSTEM_ID` to your system's name before exporting so the OSCAL title and system identifier are yours.

The OSCAL file is checked against NIST's published JSON schema in the test suite. It has not been imported into a specific GRC product. Test an import in yours before promising the format to an assessor.

## B. Email alerts

An alert is one digest email per scan that lists the new or reopened CRITICAL and HIGH POAMs. A copy is always saved as an `.eml` file in the `outbox` folder, whether or not mail is configured.

Set these for the account that runs the scans:

| Variable | Meaning | Default |
|---|---|---|
| `SMTP_HOST` | Mail relay host. Unset means save the `.eml` only | unset |
| `SMTP_PORT` | Relay port | `25` |
| `SMTP_USER`, `SMTP_PASSWORD` | Login, if the relay needs one. When set, the connection is upgraded with STARTTLS before the login is sent | unset |
| `ALERT_TO` | Recipient address | `security-team@localhost` |
| `ALERT_FROM` | Sender address | `poam@localhost` |
| `POAM_OWNER` | Default responsible party on new POAMs | `Security Team` |

Windows, for the current user:

```powershell
setx SMTP_HOST smtp.example.org
```

```powershell
setx ALERT_TO isso@example.org
```

Do not put `SMTP_PASSWORD` in a script or in this repository. Set it in the environment of the scheduled task's account.

Test: ingest a file into a scratch database and confirm the email arrives.

```powershell
.venv\Scripts\python -m poam --db work\mailtest.db ingest samples\checkov-scan1.sarif --scope mailtest
```

Delivery was tested against a local SMTP server without login. The STARTTLS and login path was not exercised during the build. Confirm it once against your relay.

## C. Backup and restore

All state is one file: `poam.db` (or the path in `POAM_DB` / `--db`).

- **Backup:** copy `poam.db` while no scan is running. Daily is enough. Keep backups as long as your records schedule requires for authorization evidence.
- **Restore:** stop the dashboard, copy the backup over `poam.db`, start it again.
- **Check a backup:** `python -m poam --db <backup-file> list` should print your POAMs.

## D. Dashboard access

The dashboard has no login and listens only on `127.0.0.1`. That is deliberate: a POAM is a list of your open weaknesses. To share it, put it behind a reverse proxy that requires authentication (for example Caddy or nginx with your SSO) rather than starting it with `--host 0.0.0.0` on an open network.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `error: ...: not SARIF ... and not Prowler JSON-OCSF` | Wrong file, or the scanner failed and wrote something else | Open the file. Rerun the scanner. |
| Everything in a scope closed at once | A partial scan was ingested without `--no-auto-close` | Re-ingest a full scan. The POAMs reopen and the history shows both events. |
| Duplicate POAMs for one weakness | Scope name or scan path changed between runs | Use the original scope and path again. Close the stray set by hand with a note. |
| No email | `SMTP_HOST` not set for the account that runs the task | Check the `.eml` in `outbox`, then set the variables for that account. |
| Dashboard shows old data | It reads the database on every page load | Refresh the page. Check `--db` points at the right file. |
