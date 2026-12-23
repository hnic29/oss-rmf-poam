# SOP-03: Schedule the automation

**Purpose:** run the scan, POAM update and export without anyone starting it. This replaces the EventBridge rule and Lambda trigger of the original.
**Who:** system administrator.

Both scheduled scripts do the same three things: scan the target with Checkov, update the POAMs, and rewrite `exports/poam.csv` and `exports/poam.oscal.json`. They append to `logs/scan.log`. If the scan fails they stop and change nothing.

Pick one option.

## Option A: Windows Task Scheduler

1. Test the script by hand first.

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\scheduled-scan.ps1 -Target C:\src\my-infra -Scope my-infra
   ```

   **Expected:** `logs\scan.log` ends with two `wrote N POAMs to exports\...` lines.

2. Register a daily task at 06:00. Replace both paths with yours.

   ```powershell
   schtasks /Create /TN "POAM scan" /SC DAILY /ST 06:00 /TR "powershell -NoProfile -ExecutionPolicy Bypass -File C:\oss-rmf-poam\scripts\scheduled-scan.ps1 -Target C:\src\my-infra -Scope my-infra"
   ```

3. Run it once and check the result code. `0x0` means success.

   ```powershell
   schtasks /Run /TN "POAM scan"
   ```

   ```powershell
   schtasks /Query /TN "POAM scan" /V /FO LIST | findstr /C:"Last Result" /C:"Last Run"
   ```

## Option B: cron (Linux, macOS)

1. Test by hand.

   ```bash
   sh scripts/scheduled-scan.sh /srv/my-infra my-infra && tail -3 logs/scan.log
   ```

2. Add to the crontab (`crontab -e`). Daily at 06:00:

   ```
   0 6 * * * /opt/oss-rmf-poam/scripts/scheduled-scan.sh /srv/my-infra my-infra
   ```

## Option C: GitHub Actions

The workflow in `.github/workflows/poam.yml` runs on every push, on demand, and every Monday at 06:00 UTC. As shipped it runs the acceptance check on the sample templates and uploads the exports as the `poam-evidence` artifact.

GitHub runners start empty each time, so the database does not persist between runs there. Use Actions as a pipeline gate and evidence producer. Keep the system of record on a machine with option A or B.

## Email alerts on a schedule

Set these environment variables for the account that runs the task (SOP-05 has the details): `SMTP_HOST`, `SMTP_PORT`, `ALERT_TO`, `ALERT_FROM`, and `SMTP_USER` / `SMTP_PASSWORD` if your relay needs a login.

## Monitoring the schedule

A schedule that silently stops is the main risk. Once a week check that `logs/scan.log` has a new entry, or look at the `last_seen` column in the CSV export: it shows the last date each open finding was confirmed by a scan.

## Verification status of this SOP

Both scripts were run by hand on Windows (PowerShell 5.1 and Git Bash), including the failed-scan path. The GitHub Actions workflow was run on GitHub. The `schtasks` and `crontab` registrations themselves were not executed during the build, because they change system configuration on the machine.
