# System Security Plan (starter)

For the POAM automation system itself. The original project shipped an SSP for its AWS deployment. This is the equivalent for the open-source version, kept short. It is a starting template: replace every value in *italics* and have your ISSO review it. It has not been assessed.

## 1. System identification

| Field | Value |
|---|---|
| System name | *POAM Automation System* |
| System owner | *name* |
| ISSO | *name* |
| Authorizing Official | *name* |
| Operational status | *Under development / Operational* |
| Hosting | One host you control. No cloud services, no external data flows except optional SMTP to your mail relay. |

## 2. Categorization (FIPS 199)

| Objective | Suggested | Reason |
|---|---|---|
| Confidentiality | Moderate | The database lists open weaknesses of the systems scanned. |
| Integrity | Moderate | POAM status and risk-acceptance records are authorization evidence. |
| Availability | Low | A day's outage delays reporting only. Scanners and systems are unaffected. |

Confirm with your own categorization. *Overall: Moderate.*

## 3. Boundary and data flow

Inside the boundary: the Python package, `poam.db`, the `exports`, `outbox` and `logs` folders, and the scheduled task. Inputs: scanner result files. Outputs: email to the mail relay, files in `exports`, HTTP on `127.0.0.1`.

## 4. Control implementation summary

| Control | How the system implements it | Responsibility |
|---|---|---|
| AC-3 Access enforcement | Dashboard listens on localhost only. Database access is governed by file permissions on `poam.db`. | You: set file permissions. Add an authenticating proxy if shared. |
| AU-2, AU-12 Audit events | Every create, auto-close, reopen and manual change is written to the `history` table with a UTC timestamp. | System. Identity of the person is not captured: record it in notes. |
| AU-9 Protection of audit information | History rows are only ever appended by the tool. There is no delete command. | You: protect and back up the file. |
| CA-2 Control assessments | Each scan is an automated assessment of the scanned scope. | System + your scanner configuration. |
| CA-5 Plan of action and milestones | POAMs are created, tracked, and exported as CSV and OSCAL. | System. Manual, non-technical findings are your process. |
| CA-7 Continuous monitoring | Scheduled scans update POAMs and alert on new CRITICAL and HIGH items. | You: keep the schedule running (SOP-03). |
| CM-6 Configuration settings | SLA days and mail settings are environment variables. The control map is a versioned file. | You. |
| CP-9 System backup | State is one file. Backup procedure in SOP-05. | You. |
| IA-2 Identification and authentication | None in the application. Relies on operating-system login to the host. | You. |
| RA-5 Vulnerability monitoring and scanning | Provided by the scanners (Checkov, Trivy, Prowler). This system tracks their findings. | You: scanner coverage and frequency. |
| SC-8 Transmission confidentiality | SMTP login is only sent after STARTTLS. HTTP is local only. | You: TLS at the proxy if the dashboard is shared. |
| SI-2 Flaw remediation | Due dates by risk, overdue flags, automatic closure when a fix is confirmed by a scan. | System + remediation owners. |
| SI-10 Information input validation | Scanner files are validated before use. Scanner text is escaped in the dashboard and CSV. | System. |

## 5. Known gaps

No application login, no per-user attribution in the history, single host. See "Limits" in the README and "Not verified" in `VERIFICATION.md`.
