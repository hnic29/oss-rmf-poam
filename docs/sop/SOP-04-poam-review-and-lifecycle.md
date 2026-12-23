# SOP-04: POAM review and lifecycle

**Purpose:** keep each POAM accurate from discovery to closure. Supports NIST SP 800-53 CA-5 (Plan of Action and Milestones) and CA-7 (Continuous Monitoring).
**Who:** ISSO runs the review. System owner assigns work. Authorizing Official approves risk acceptance.
**When:** weekly, and after any scan that raises an alert.

## Statuses

| Status | Meaning | Set by |
|---|---|---|
| `OPEN` | Reported by a scanner, not yet worked | Automation |
| `IN_PROGRESS` | Remediation assigned and under way | Person |
| `CLOSED` | Fixed. The scanner no longer reports it, or a person verified the fix | Automation or person |
| `RISK_ACCEPTED` | Will not be fixed for now. Needs a written justification | Person, with AO approval |
| `FALSE_POSITIVE` | The finding is wrong. Needs a written justification | Person |

What the automation does on each scan:

- New finding: creates a POAM, sets the due date from the risk rating, emails if CRITICAL or HIGH.
- Finding still present: updates `last_seen`. No duplicate.
- Finding gone: `OPEN` and `IN_PROGRESS` items in that scope become `CLOSED`.
- Closed finding returns: the same POAM is reopened with a new due date. The history shows the regression.
- `RISK_ACCEPTED` and `FALSE_POSITIVE` are never changed by a scan.

## Weekly review

1. Open the dashboard and read the **Overdue** and **Critical** tiles.

   ```powershell
   .venv\Scripts\python -m poam serve
   ```

2. For each new item, assign an owner and move it to in progress. Put the ticket number in the note.

   ```powershell
   .venv\Scripts\python -m poam update POAM-0014 --status IN_PROGRESS --owner "DBA Team" --note "Change ticket CHG-1042"
   ```

3. For each overdue item, either escalate or record a new date with the reason.

   ```powershell
   .venv\Scripts\python -m poam update POAM-0014 --due 2027-02-15 --note "Vendor patch delayed, approved by ISSO"
   ```

4. Confirm the control on any item marked `UNMAPPED` or `mapping: keyword` (SOP-02, "After every ingest").

5. Export the current POAM for the record (SOP-05).

## Risk acceptance

1. Obtain the Authorizing Official's decision in writing.
2. Record it. The command refuses to run without `--note`.

   ```powershell
   .venv\Scripts\python -m poam update POAM-0010 --status RISK_ACCEPTED --note "Dev database, no production data. Accepted by AO J. Smith 2026-12-22, review 2027-06-01."
   ```

3. Put the review date in the note. To end an acceptance, set the item back to `OPEN`. The next scan then manages it again.

## Closing an item by hand

Use this for findings that no scanner will re-check, for example a one-off assessment result.

```powershell
.venv\Scripts\python -m poam update POAM-0031 --status CLOSED --note "Verified by ISSO, evidence in ticket SEC-88"
```

If a scanner still reports the finding, the next scan reopens it. That is intended.

## Audit trail

Every automatic and manual change is stored with a UTC timestamp.

```powershell
.venv\Scripts\python -m poam history POAM-0014
```

```
2026-12-23T05:42:10+00:00  POAM-0014  CREATED      checkov finding CKV_AWS_17 on work/demo/iac/template.yaml line 29
2026-12-23T05:42:26+00:00  POAM-0014  UPDATED      status: OPEN -> IN_PROGRESS; responsible_party: Security Team -> DBA Team | Change ticket CHG-1042
```

The history records what changed and when, not who. On a shared machine put your name in `--note`, or restrict who can run the tool with file permissions on `poam.db`.
