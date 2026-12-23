# Audit of the original project

Subject: [joserodriguezthe1/nist-rmf-automated-poam-system](https://github.com/joserodriguezthe1/nist-rmf-automated-poam-system), commit `6b5040e`, read on 2026-12-22.

## What it is

About 210 lines of Python in four AWS Lambda functions, six CloudFormation nested stacks, a static dashboard and a System Security Plan. The flow:

```
Security Hub / GuardDuty -> EventBridge rule -> Lambda (poam_engine) -> DynamoDB + SNS email
                                                DynamoDB -> Lambda (poam_api) -> API Gateway -> S3 static dashboard
                                                DynamoDB -> Lambda (poam_exporter) -> CSV in S3
```

It is a sound portfolio design: event-driven, small, and it covers the POAM basics (control mapping, risk-based due dates, alerting, export). Every runtime piece is a proprietary AWS service, and Security Hub and GuardDuty are billed after their 30-day trial.

## Findings

| # | Finding | Where | Effect | Handled here |
|---|---|---|---|---|
| 1 | No deduplication. Each event inserts a new record with a fresh UUID. | `lambda/poam_engine.py` handler | Security Hub re-sends findings on every update, so one weakness becomes many POAMs. | One POAM per source + scope + rule + resource (fingerprint, `UNIQUE` in SQLite). |
| 2 | `CRITICAL` severity is not handled. `get_milestone_date` only knows HIGH, MEDIUM, LOW and defaults to the LOW value. | `lambda/poam_engine.py` | The worst findings get the longest deadline (180 days) and no email. | CRITICAL = 15 days and is alerted. |
| 3 | POAM records expire. Each item gets a `ttl` of 365 days. | `lambda/poam_engine.py` | Authorization evidence deletes itself after a year. | No expiry. Closed items are kept with their history. |
| 4 | No lifecycle. Nothing updates or closes a POAM. Status is `OPEN` forever. | all Lambdas | The POAM cannot show remediation progress. | Auto-close when a finding stops being reported, reopen on regression, manual status changes with justification, audit history. |
| 5 | The API is public and unauthenticated (`AuthorizationType: NONE`, CORS `*`), and the dashboard bucket turns off all public access blocks. | `cloudformation/stacks/05-api-dashboard.yaml`, `lambda/poam_api.py` | The list of the system's open weaknesses is readable by anyone with the URL. | Server binds to `127.0.0.1` by default and is read-only. |
| 6 | Unknown controls silently become `CA-7`. | `lambda/control_mapper.py` | Unmapped findings look mapped. | Unmapped findings are labelled `UNMAPPED`, and every POAM records how its control was decided (`mapping_basis`). |
| 7 | Hand-written map of 30 Security Hub controls, although Security Hub findings already carry NIST references in `Compliance.RelatedRequirements`. | `lambda/control_mapper.py` | Most findings fall into finding 6. | Prowler's built-in NIST 800-53 Rev 5 mapping is used as-is. Other scanners use an editable mapping file. |
| 8 | `table.scan()` is not paginated. | `poam_api.py`, `poam_exporter.py` | Results stop at 1 MB with no warning. | SQLite query, no page limit. |
| 9 | Only the first resource of a finding is recorded, and a finding with an empty `Resources` list raises `IndexError`. | `lambda/poam_engine.py` | Some events fail the whole batch. | Parsers tolerate missing fields (tested with malformed input). |
| 10 | The exporter Lambda has no CloudFormation resource and no schedule. | `cloudformation/stacks/` | The CSV export is never produced unless run by hand. | `export` command, called by the scheduled scripts. |
| 11 | The API Gateway IAM role points at `poam-engine`, not the API handler, and is not referenced. | `cloudformation/stacks/01-iam-roles.yaml` | Dead configuration. | Not applicable. |
| 12 | No tests. | repository | Behaviour is unverified. | 17 unit tests and a 22-check live acceptance run. |
| 13 | Lambda code bucket name is hard-coded (`grc-cloudformation-artifacts`). | stacks 04, 05 | Deployment fails in any other account until edited. | Not applicable. |

Findings 1 to 5 change the outcome of a POAM process and were the reason to redesign rather than port the code line by line.

## Service-by-service replacement

| Original (AWS) | Open-source replacement | License |
|---|---|---|
| Security Hub, GuardDuty | Checkov (IaC), Trivy (IaC, images, hosts), Prowler (live AWS / Azure / GCP / Kubernetes) | Apache-2.0 |
| EventBridge rule | Windows Task Scheduler, cron, or GitHub Actions schedule | n/a |
| Lambda POAM engine | `poam/` Python package, standard library only | MIT |
| DynamoDB | SQLite | public domain |
| SNS email | SMTP via Python `smtplib` | PSF |
| API Gateway + Lambda | `http.server` from the Python standard library | PSF |
| S3 static dashboard | Same server, one HTML file | MIT |
| S3 CSV exporter | `export` command: CSV and OSCAL POA&M JSON | MIT |
| CloudFormation | `git clone` and a virtual environment | n/a |

GuardDuty is threat detection (runtime behaviour), not posture scanning. The scanners above replace the compliance findings that feed the POAM. If you need the threat-detection side, Wazuh or Falco are the usual open-source choices and both can emit findings you could convert to SARIF. That is outside this proof of concept.
