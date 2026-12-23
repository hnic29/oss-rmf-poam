"""Live proof of concept: runs the real pipeline (real Checkov scans) and scores it.

    python scripts/acceptance.py            # prints PASS/FAIL per check, exits 1 below 96 %

Leaves its working files in work/demo (database, exports, alert emails) so you can inspect them
or point the dashboard at them:  python -m poam --db work/demo/poam.db serve
"""
import csv
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import urllib.request
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
from poam import outputs, server, store  # noqa: E402

WORK = ROOT / "work" / "demo"
DB = str(WORK / "poam.db")
results = []


def check(name, fn):
    try:
        detail = fn()
        results.append((name, "PASS", detail or ""))
    except Exception as e:  # a failed check must not stop the rest of the run
        results.append((name, "FAIL", f"{type(e).__name__}: {e}"))
    print(f"  [{results[-1][1]}] {name}" + (f"  ({results[-1][2]})" if results[-1][2] else ""), flush=True)


def cli(*args, ok=True):
    r = subprocess.run([sys.executable, "-m", "poam", "--db", DB, *map(str, args)], capture_output=True, text=True)
    assert (r.returncode == 0) == ok, f"exit {r.returncode}: {r.stdout}{r.stderr}"
    return r.stdout + r.stderr


def poams(**kw):
    db = store.connect(DB)
    try:
        return store.rows(db, **kw)
    finally:
        db.close()


def by_rule(rule):
    return next(p for p in poams() if p["finding_id"] == rule)


def pid(rule):  # POAM numbers follow the scanner's result order, which differs between platforms
    return by_rule(rule)["poam_id"]


def expect(cond, detail=""):
    assert cond, detail
    return detail


if WORK.exists():
    try:
        shutil.rmtree(WORK)
    except OSError as e:  # a half-deleted folder would make every result below meaningless
        sys.exit(f"cannot reset {WORK}: {e}\nStop anything using it (a running 'poam serve'?) and retry.")
(WORK / "iac").mkdir(parents=True)
shutil.copy(ROOT / "samples" / "iac" / "template.yaml", WORK / "iac")
today = date.today()
due = lambda days: (today + timedelta(days=days)).isoformat()

# A local mail server stands in for your SMTP relay so alert delivery is really exercised.
inbox = []
try:
    from aiosmtpd.controller import Controller
    from aiosmtpd.handlers import Message

    class Sink(Message):
        def handle_message(self, message):
            inbox.append(message)

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        smtp_port = s.getsockname()[1]
    smtp = Controller(Sink(), hostname="127.0.0.1", port=smtp_port)
    smtp.start()
    os.environ.update(SMTP_HOST="127.0.0.1", SMTP_PORT=str(smtp_port), ALERT_TO="isso@example.org")
except ImportError:
    smtp = None

print("\n1. Scan and ingest (replaces Security Hub -> EventBridge -> Lambda)")
out1 = []
check("Checkov scans the IaC and POAMs are created from its findings",
      lambda: (out1.append(cli("scan", WORK / "iac", "--scope", "demo-app", "--outbox", WORK / "outbox")),
               expect("22 created" in out1[0], out1[0].splitlines()[0]))[1])
check("Every POAM is mapped to a NIST SP 800-53 control",
      lambda: expect(all(p["control_id"] != "UNMAPPED" for p in poams()),
                     f"{len({c.strip() for p in poams() for c in p['control_id'].split(',')})} distinct controls"))
check("Risk-based due dates: HIGH 30 / MEDIUM 90 / LOW 180 days",
      lambda: expect([by_rule(r)["scheduled_completion"] for r in ("CKV_AWS_16", "CKV_AWS_18", "CKV_AWS_23")]
                     == [due(30), due(90), due(180)]))
check("CRITICAL findings get 15 days (original: fell through to 180)",
      lambda: expect(by_rule("CKV_AWS_24")["scheduled_completion"] == due(15), by_rule("CKV_AWS_24")["scheduled_completion"]))
check("POAM record has every field of the original data model",
      lambda: expect({"poam_id", "control_id", "status", "risk_rating", "finding_id", "title", "description", "resource",
                      "scheduled_completion", "milestone_1", "responsible_party", "date_identified"} <= set(poams()[0])))

print("\n2. Alerts (replaces SNS)")
check("Alert email written for new CRITICAL/HIGH POAMs",
      lambda: expect(len(list((WORK / "outbox").glob("*.eml"))) == 1, "1 digest .eml in work/demo/outbox"))
check("Alert email delivered over SMTP",
      lambda: expect(smtp is not None and len(inbox) == 1 and "13 new CRITICAL/HIGH" in inbox[0]["Subject"],
                     inbox[0]["Subject"][:60] if inbox else "aiosmtpd not installed, delivery not exercised"))

print("\n3. Lifecycle (the original had none)")
check("Re-scan creates no duplicate POAMs",
      lambda: expect("0 created, 22 unchanged" in cli("scan", WORK / "iac", "--scope", "demo-app", "--outbox", WORK / "outbox")
                     and len(poams()) == 22, "22 POAMs after second scan"))
check("Prowler JSON-OCSF ingested with the scanner's own NIST mapping (sample file)",
      lambda: (cli("ingest", "samples/prowler-ocsf-sample.json", "--scope", "aws-111122223333", "--outbox", WORK / "outbox"),
               expect(by_rule("iam_root_mfa_enabled")["control_id"].startswith("AC-2(1)")
                      and by_rule("iam_root_mfa_enabled")["mapping_basis"] == "scanner", by_rule("iam_root_mfa_enabled")["control_id"]))[1])
shutil.copy(ROOT / "samples" / "iac-fixed" / "template.yaml", WORK / "iac")
check("After remediation the fixed findings auto-close, the rest stay open",
      lambda: expect("13 unchanged, 0 reopened, 9 auto-closed" in cli("scan", WORK / "iac", "--scope", "demo-app", "--outbox", WORK / "outbox")
                     and by_rule("CKV_AWS_24")["status"] == "CLOSED" and by_rule("iam_root_mfa_enabled")["status"] == "OPEN",
                     "9 closed, Prowler POAMs untouched"))
check("Risk acceptance is refused without a justification",
      lambda: expect("needs --note" in cli("update", pid("CKV_AWS_16"), "--status", "RISK_ACCEPTED", ok=False)))
check("Status, owner and due date can be updated",
      lambda: (cli("update", pid("CKV_AWS_16"), "--status", "RISK_ACCEPTED", "--note", "Dev database, no production data. Accepted by ISSO."),
               cli("update", pid("CKV_AWS_17"), "--status", "IN_PROGRESS", "--owner", "DBA Team", "--note", "Change ticket CHG-1042"),
               expect(by_rule("CKV_AWS_16")["status"] == "RISK_ACCEPTED" and by_rule("CKV_AWS_17")["responsible_party"] == "DBA Team"))[2])
check("Every change is in the audit history",
      lambda: expect("AUTO_CLOSED" in cli("history") and "CHG-1042" in cli("history", pid("CKV_AWS_17")), f"{len(cli('history').splitlines())} history rows"))
check("Records are kept (no 365-day expiry as in the original)",
      lambda: expect(len(poams(status="CLOSED")) == 9, "closed POAMs still stored"))

print("\n4. API and dashboard (replaces API Gateway + Lambda + public S3 site)")
srv = server.make_server(DB, port=0)
threading.Thread(target=srv.serve_forever, daemon=True).start()
get = lambda path: urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}{path}").read().decode()
check("GET /api/poams returns all POAMs as JSON", lambda: expect(len(json.loads(get("/api/poams"))) == 24, "24 records"))
check("API filters by status and risk",
      lambda: expect(len(json.loads(get("/api/poams?status=CLOSED"))) == 9
                     and {p["risk_rating"] for p in json.loads(get("/api/poams?risk=CRITICAL"))} == {"CRITICAL"}))
check("Summary endpoint counts match", lambda: expect(json.loads(get("/api/summary"))["active"] == 14, "14 active"))
check("Dashboard page is served", lambda: expect("Plan of Action" in get("/")))
check("Server listens on localhost only by default (original: public, no auth)",
      lambda: expect(srv.server_address[0] == "127.0.0.1", srv.server_address[0]))

print("\n5. Exports (replaces the S3 CSV exporter)")
check("CSV export contains all POAMs with the original columns",
      lambda: (cli("export", "--csv", WORK / "exports" / "poam.csv", "--oscal", WORK / "exports" / "poam.oscal.json"),
               expect(len(list(csv.DictReader(open(WORK / "exports" / "poam.csv", encoding="utf-8")))) == 24, "24 rows"))[1])


def oscal_valid():
    import jsonschema
    text = (ROOT / "tests" / "oscal_poam_schema.json").read_text(encoding="utf-8")
    schema = json.loads(text.replace("\\\\p{L}", "[^\\\\W\\\\d_]").replace("\\\\p{N}", "\\\\d"))
    doc = json.loads((WORK / "exports" / "poam.oscal.json").read_text(encoding="utf-8"))
    errors = [e.message for e in jsonschema.Draft7Validator(schema).iter_errors(doc)]
    return expect(not errors, "0 schema errors, OSCAL 1.1.2" if not errors else str(errors[:2]))


check("OSCAL POA&M export validates against NIST's official JSON schema", oscal_valid)

print("\n6. Regression suite")
check("Unit tests pass",
      lambda: (lambda r: expect(r.returncode == 0, r.stderr.strip().splitlines()[-3]))(
          subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], capture_output=True, text=True)))

srv.shutdown()
if smtp:
    smtp.stop()
passed = sum(r[1] == "PASS" for r in results)
score = 100 * passed / len(results)
(WORK / "acceptance.json").write_text(json.dumps(
    {"date": today.isoformat(), "passed": passed, "total": len(results), "score": round(score, 1),
     "checks": [dict(zip(("check", "result", "detail"), r)) for r in results]}, indent=2), encoding="utf-8")
print(f"\nRESULT: {passed}/{len(results)} checks passed = {score:.1f} %  (target 96 %)")
sys.exit(0 if score >= 96 else 1)
