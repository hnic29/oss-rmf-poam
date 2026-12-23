# Verification

How "working" was measured, what the evidence is, and what was not tested.

## Result

| Measure | Result | Where it ran |
|---|---|---|
| Live acceptance run (`scripts/acceptance.py`) | **22 of 22 checks pass (100 %)**, target was 96 % | Windows 11 with Python 3.12, and Ubuntu on GitHub Actions |
| Unit tests (`python -m unittest discover -s tests`) | 21 of 21 pass | same two platforms |
| Trivy 0.77.0 through the Docker runner | 19 findings ingested, 18 mapped to controls by keyword, 1 left `UNMAPPED` | GitHub Actions |
| Trivy 0.77.0 through the WSL runner (no Docker on the machine) | Distro `poam-scanner` created from scratch in about 7 seconds, same 19 findings, re-scan reused the distro with 0 duplicates | Windows 11, WSL 2.7.13 |
| Dashboard in a real browser | Tiles, table, status filter and search work, no console errors | Windows, Chromium |
| Scheduled scripts run by hand | `scheduled-scan.ps1` and `scheduled-scan.sh` both complete, and both stop on a failed scan | Windows (PowerShell 5.1, Git Bash) |

The acceptance run is not a mock. It runs Checkov 3.4.15 against `samples/iac`, replaces the template with the remediated version, scans again, and checks the database, the email server's inbox, the HTTP API and the export files.

Reproduce it:

```powershell
.venv\Scripts\python scripts\acceptance.py
```

## The 22 acceptance checks

Each feature of the original project has at least one check. Checks marked "fix" cover a defect found in the audit.

| # | Check | Original feature or audit fix |
|---|---|---|
| 1 | Checkov scans the IaC and 22 POAMs are created | Automated POAM generation |
| 2 | Every POAM is mapped to a NIST SP 800-53 control | Control mapping |
| 3 | Due dates: HIGH 30, MEDIUM 90, LOW 180 days | Risk-based milestones |
| 4 | CRITICAL gets 15 days | Fix: audit finding 2 |
| 5 | Record has every field of the original data model | POAM data model |
| 6 | Alert email written for new CRITICAL/HIGH | Email alerts |
| 7 | Alert delivered over SMTP to a local mail server | Email alerts |
| 8 | Second scan creates no duplicates | Fix: audit finding 1 |
| 9 | Prowler JSON-OCSF ingested with its own NIST mapping | Control mapping, fix: finding 7 |
| 10 | After remediation 9 POAMs auto-close, 13 stay open, other scope untouched | Fix: finding 4 |
| 11 | Risk acceptance refused without justification | Fix: finding 4 |
| 12 | Status, owner and due date can be updated | Fix: finding 4 |
| 13 | Every change is in the audit history | Fix: finding 4 |
| 14 | Closed records are kept | Fix: finding 3 |
| 15 | `GET /api/poams` returns all POAMs | REST API |
| 16 | API filters by status and risk | REST API |
| 17 | Summary endpoint counts match the database | Web dashboard |
| 18 | Dashboard page is served | Web dashboard |
| 19 | Server listens on localhost only | Fix: finding 5 |
| 20 | CSV export has all POAMs and the original columns | CSV export |
| 21 | OSCAL POA&M export validates against NIST's JSON schema (v1.1.2) | New |
| 22 | Unit test suite passes | Fix: finding 12 |

The unit tests add cases the live run does not: reopening after a regression, `--no-auto-close`, human decisions surviving rescans, malformed input being rejected, keyword and unmapped labelling, CSV formula-injection escaping, and overdue flags.

## Defects found and fixed during verification

| Found by | Defect | Fix |
|---|---|---|
| Second local acceptance run | `poam serve` kept the database file open, so the demo folder could not be reset on Windows while the dashboard ran. The run scored 19 of 22 on stale data. | `serve` releases its connection. The acceptance script now stops with a clear message instead of continuing on a half-deleted folder. |
| First GitHub Actions run (21 of 22) | The acceptance script used fixed POAM numbers. Checkov orders results differently on Linux. | The script looks POAMs up by rule id. The product code was not at fault. |
| Unit test | An OSCAL document with no POAM items is invalid under NIST's schema. | Export refuses an empty POAM with an explanation. |

## Not verified

These were not exercised. Treat them as untested until you run them once.

| Item | Why | What to do |
|---|---|---|
| Prowler against a live cloud account | No cloud credentials were available. The parser was written from Prowler's source code and tested with a hand-built sample in that layout. | Run SOP-02 section B on a non-production account. |
| Windows Task Scheduler and cron registration | They change system configuration. The scripts they call were tested. | Follow SOP-03 and check the first scheduled run. |
| SMTP with STARTTLS and login | Tested only against a local server without login. | Send one test alert through your relay (SOP-05). |
| OSCAL import into a GRC product | Schema-valid, but no product was available to import it. | Test an import before relying on it. |
| The control map as a compliance statement | Written for this proof of concept, not reviewed by an assessor. | Review `mappings/controls.json` with your ISSO. |
| Trivy native runner | Trivy is not installed natively on either test machine. Selection order is unit-tested, the run itself is not. | Install Trivy and run one scan. |
| WSL runner when WSL is absent, or on ARM Windows | Only the error message path for "no runner" is unit-tested. The distro is x86-64 only. | On ARM, install Trivy natively. |
| macOS | Not run. Nothing platform-specific is used beyond what Linux and Windows exercise. | Run the acceptance script. |
| Large volumes | Largest run was 24 POAMs. | Expected to be fine into the thousands (single SQLite file, indexed fingerprint), not measured. |

Trivy is pinned to 0.77.0 (released 2026-12-01) in both the WSL and Docker runners. Older Trivy releases are no longer downloadable from GitHub, so update the version and checksum in `poam/trivy.py` together when you move to a newer one.

## CI evidence

Workflow: `.github/workflows/poam.yml`. Runs: <https://github.com/hnic29/oss-rmf-poam/actions>. Each run uploads a `poam-evidence` artifact with the exports, alert emails and `acceptance.json`.
