# oss-rmf-poam

Automated Plan of Action and Milestones (POA&M) for the NIST Risk Management Framework, built only from open-source tools. No cloud account, no paid service, and Docker is optional.

It is an open-source rebuild of [joserodriguezthe1/nist-rmf-automated-poam-system](https://github.com/joserodriguezthe1/nist-rmf-automated-poam-system), which does the same job with ten AWS services. The audit of that project is in [docs/AUDIT.md](docs/AUDIT.md).

![POAM dashboard](docs/screenshots/01-poam-dashboard.png)

## What it does

1. An open-source scanner (Checkov, Trivy, Prowler, or anything that writes SARIF) checks your infrastructure.
2. Each finding becomes a POAM, mapped to NIST SP 800-53 Rev 5 controls, with a due date set by its risk.
3. New CRITICAL and HIGH items are emailed.
4. On the next scan nothing is duplicated. Fixed findings close themselves. Findings that come back reopen.
5. People record owners, progress and risk acceptance. Every change is kept in an audit history.
6. A dashboard and read-only REST API show the current state. Exports are CSV and NIST OSCAL POA&M JSON.

```
Checkov / Trivy / Prowler            (replaces Security Hub, GuardDuty)
        |  SARIF or JSON-OCSF file
        v
Task Scheduler / cron / Actions      (replaces EventBridge)
        v
python -m poam ingest                (replaces the Lambda POAM engine)
        |
   +----+------------+
   v                 v
SQLite poam.db     SMTP email        (replaces DynamoDB, SNS)
   |
   +--> python -m poam serve         (replaces API Gateway + S3 dashboard)
   +--> python -m poam export        (replaces the S3 CSV exporter; adds OSCAL)
```

## Quick start

Needs Python 3.10+ and git. Windows shown; on Linux or macOS use `python3` and `.venv/bin/python`.

```powershell
git clone https://github.com/hnic29/oss-rmf-poam.git
```

```powershell
cd oss-rmf-poam
```

```powershell
python -m venv .venv; .venv\Scripts\python -m pip install -r requirements-dev.txt
```

Prove it works on your machine (real Checkov scans, 22 checks):

```powershell
.venv\Scripts\python scripts\acceptance.py
```

Look at the result:

```powershell
.venv\Scripts\python -m poam --db work\demo\poam.db serve
```

Then scan your own infrastructure code:

```powershell
.venv\Scripts\python -m poam scan C:\path\to\your\terraform-or-cloudformation --scope my-system
```

## Commands

| Command | What it does |
|---|---|
| `python -m poam scan <folder> --scope <name>` | Run Checkov on a folder, then ingest the result |
| `python -m poam scan <folder> --scope <name> --scanner trivy` | Same with Trivy. Uses a native install, else Docker, else a WSL distro it sets up itself |
| `python -m poam ingest <file> --scope <name>` | Ingest a SARIF or Prowler JSON-OCSF file from any scanner |
| `python -m poam list [--status S] [--risk R]` | Show POAMs |
| `python -m poam update <id> [--status S] [--owner O] [--due D] [--note N]` | Record a human decision |
| `python -m poam history [<id>]` | Audit trail |
| `python -m poam export --csv <file> --oscal <file>` | Write exports |
| `python -m poam serve [--port 8080]` | Dashboard and API on localhost |

Add `--db <file>` before the command to use a database other than `poam.db`.

## Standard operating procedures

| SOP | Covers |
|---|---|
| [SOP-01](docs/sop/SOP-01-install-and-first-run.md) | Install and first run |
| [SOP-02](docs/sop/SOP-02-scan-and-ingest.md) | Scanning with Checkov, Prowler, Trivy; control mapping; due dates |
| [SOP-03](docs/sop/SOP-03-schedule-automation.md) | Scheduling with Task Scheduler, cron or GitHub Actions |
| [SOP-04](docs/sop/SOP-04-poam-review-and-lifecycle.md) | Weekly review, statuses, risk acceptance, audit trail |
| [SOP-05](docs/sop/SOP-05-exports-alerts-backup.md) | CSV and OSCAL exports, email setup, backup, troubleshooting |

## Proof

Full evidence and the list of what was not tested: [docs/VERIFICATION.md](docs/VERIFICATION.md).

| Evidence | Screenshot |
|---|---|
| Live acceptance run, 22 of 22 checks | ![acceptance](docs/screenshots/03-acceptance-run.png) |
| POAM list and audit history from the CLI | ![cli](docs/screenshots/04-cli-list-and-history.png) |
| REST API response | ![api](docs/screenshots/02-api-response.png) |
| Alert email for CRITICAL and HIGH items | ![email](docs/screenshots/05-email-alert.png) |
| OSCAL POA&M export | ![oscal](docs/screenshots/06-oscal-export.png) |
| Unit tests | ![tests](docs/screenshots/07-unit-tests.png) |
| GitHub Actions run (Checkov and Trivy) | ![ci](docs/screenshots/08-github-actions-run.png) |
| Trivy through the WSL fallback on a machine without Docker | ![wsl](docs/screenshots/09-trivy-via-wsl.png) |

## NIST RMF coverage

| RMF step | How this project supports it |
|---|---|
| Categorize | Out of scope for a tool. Record your FIPS 199 category in your SSP. |
| Select | `mappings/controls.json` ties scanner rules to SP 800-53 Rev 5 controls. Prowler brings its own mapping. |
| Implement | Your infrastructure code is the baseline. Checkov and Trivy check it before deployment. |
| Assess | Each scan is an automated control assessment. Results are kept per finding. |
| Authorize | POAM exports (CSV, OSCAL) and the audit history are package artifacts (CA-5). |
| Monitor | Scheduled scans update the POAM continuously and alert on new high-risk items (CA-7). |

## How controls are mapped

Each POAM records how its control was chosen, in the `mapping_basis` field:

| Value | Meaning | Trust |
|---|---|---|
| `scanner` | The scanner supplied the NIST control (Prowler) | Vendor-maintained mapping |
| `rule` | Exact rule entry in `mappings/controls.json` | Reviewed by whoever maintains that file |
| `keyword` | Matched a keyword such as "encrypt" or "public" | A guess. Confirm it. |
| `unmapped` | Nothing matched. Control shows as `UNMAPPED` | Needs a person |

The shipped rule map covers the 23 Checkov AWS rules used in the samples. It was written for this proof of concept and has not been reviewed by an assessor. Extend and review it for your own rule set (SOP-02).

## Limits

- The dashboard has no login. It listens on localhost only. Put an authenticating proxy in front to share it.
- The history records what changed and when, not who.
- One machine, one SQLite file. Fine for thousands of POAMs, not built for many concurrent writers.
- Scanners find technical misconfigurations. Policy, procedure and physical controls still need manual POAM entries, which this tool does not create.
- Threat detection (the GuardDuty half of the original) is not replaced. See the note at the end of the audit.

## Layout

```
poam/            engine: parsers.py, store.py, outputs.py, server.py, trivy.py, __main__.py  (standard library only)
mappings/        scanner rule -> NIST control map
dashboard/       single-page dashboard
samples/         insecure and remediated templates, real Checkov output, Prowler sample
scripts/         acceptance.py, scheduled-scan.ps1, scheduled-scan.sh
tests/           unit tests and NIST's OSCAL POA&M schema
docs/            AUDIT.md, VERIFICATION.md, sop/, screenshots/
```

## Credits and license

Concept and data model from [nist-rmf-automated-poam-system](https://github.com/joserodriguezthe1/nist-rmf-automated-poam-system) by joserodriguezthe1. No code from that project is used here. Scanners: [Checkov](https://github.com/bridgecrewio/checkov), [Trivy](https://github.com/aquasecurity/trivy), [Prowler](https://github.com/prowler-cloud/prowler). The OSCAL schema in `tests/` is published by NIST.

MIT License. See [LICENSE](LICENSE).
