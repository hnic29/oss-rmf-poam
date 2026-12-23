"""Command line: python -m poam {scan,ingest,list,update,history,export,serve}"""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from . import outputs, parsers, server, store, trivy


def do_ingest(db, file, scope, auto_close, outbox):
    source, findings = parsers.load(file)
    r = store.ingest(db, findings, source, scope, auto_close=auto_close)
    new = r["created"] + r["reopened"]
    eml = outputs.alert(store.rows(db, ids=new), outbox) if new else None
    print(f"{source} scan of {scope}: {len(findings)} findings -> {len(r['created'])} created, "
          f"{r['unchanged']} unchanged, {len(r['reopened'])} reopened, {len(r['closed'])} auto-closed")
    if eml:
        print(f"alert: {eml}")


def run_checkov(target):
    """Scan a folder of IaC with Checkov (pip install checkov) and return the SARIF path."""
    out = tempfile.mkdtemp(prefix="poam-scan-")
    subprocess.run([sys.executable, "-m", "checkov.main", "-d", target, "-o", "sarif",
                    "--output-file-path", out, "--soft-fail", "--quiet"],
                   stdout=subprocess.DEVNULL, check=False)
    sarif = Path(out) / "results_sarif.sarif"
    if not sarif.exists():  # no file = scan failed; never treat that as a clean scan
        raise OSError(f"Checkov produced no SARIF for {target}. Is it installed (pip install checkov)?")
    return sarif


def main(argv=None):
    ap = argparse.ArgumentParser(prog="poam", description="Open-source NIST RMF POAM automation")
    ap.add_argument("--db", help="SQLite file (default: $POAM_DB or poam.db)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("ingest", help="create/update/close POAMs from one complete scan result file")
    p.add_argument("file", help="SARIF (Checkov, Trivy, Semgrep, ...) or Prowler JSON-OCSF")
    p.add_argument("--scope", required=True, help="what was scanned, e.g. prod-aws or repo name; keep it stable")
    p.add_argument("--no-auto-close", action="store_true", help="partial scan: do not close missing findings")
    p.add_argument("--outbox", default="outbox", help="folder for alert .eml files")

    p = sub.add_parser("scan", help="run Checkov or Trivy on a folder of IaC, then ingest the result")
    p.add_argument("target", help="folder with Terraform / CloudFormation / Kubernetes / Dockerfiles")
    p.add_argument("--scope", required=True)
    p.add_argument("--scanner", choices=["checkov", "trivy"], default="checkov",
                   help="trivy runs natively, in Docker, or (no Docker on Windows) in a WSL distro it sets up")
    p.add_argument("--outbox", default="outbox")

    p = sub.add_parser("list", help="show POAMs")
    p.add_argument("--status", choices=store.STATUSES)
    p.add_argument("--risk", choices=list(store.DEFAULT_SLA))

    p = sub.add_parser("update", help="change status, owner or due date (recorded in history)")
    p.add_argument("id", help="POAM-0007 or 7")
    p.add_argument("--status", choices=store.STATUSES)
    p.add_argument("--owner")
    p.add_argument("--due", help="YYYY-MM-DD")
    p.add_argument("--note", default="", help="justification; required for RISK_ACCEPTED / FALSE_POSITIVE")

    p = sub.add_parser("history", help="audit trail")
    p.add_argument("id", nargs="?")

    p = sub.add_parser("export", help="write CSV and/or OSCAL POA&M JSON")
    p.add_argument("--csv")
    p.add_argument("--oscal")

    p = sub.add_parser("serve", help="dashboard + read-only API")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)

    a = ap.parse_args(argv)
    db = store.connect(a.db)
    row_id = lambda s: int(s.upper().removeprefix("POAM-"))
    try:
        if a.cmd == "ingest":
            do_ingest(db, a.file, a.scope, not a.no_auto_close, a.outbox)
        elif a.cmd == "scan":
            if not Path(a.target).is_dir():
                raise OSError(f"{a.target} is not a folder")
            if a.scanner == "trivy":
                sarif, runner = trivy.run(a.target)
                print(f"trivy ran via {runner}")
            else:
                sarif = run_checkov(a.target)
            do_ingest(db, sarif, a.scope, True, a.outbox)
        elif a.cmd == "list":
            print(f"{'ID':<10}{'RISK':<10}{'STATUS':<15}{'DUE':<12}{'CONTROLS':<18}TITLE")
            for p in store.rows(db, a.status, a.risk):
                due = p["scheduled_completion"] + ("!" if p["overdue"] else "")
                print(f"{p['poam_id']:<10}{p['risk_rating']:<10}{p['status']:<15}{due:<12}{p['control_id'][:16]:<18}{p['title'][:70]}")
        elif a.cmd == "update":
            store.update(db, row_id(a.id), a.status, a.owner, a.due, a.note)
            print(f"{store.poam_id(row_id(a.id))} updated")
        elif a.cmd == "history":
            for h in store.history(db, row_id(a.id) if a.id else None):
                print(f"{h['ts']}  {store.poam_id(h['poam_id'])}  {h['event']:<12} {h['detail']}")
        elif a.cmd == "export":
            if not (a.csv or a.oscal):
                ap.error("export needs --csv and/or --oscal")
            poams = store.rows(db)
            for path, text in ((a.csv, outputs.to_csv(poams) if a.csv else None),
                               (a.oscal, json.dumps(outputs.to_oscal(poams), indent=2) if a.oscal else None)):
                if path:
                    Path(path).parent.mkdir(parents=True, exist_ok=True)
                    Path(path).write_text(text, encoding="utf-8")
                    print(f"wrote {len(poams)} POAMs to {path}")
        elif a.cmd == "serve":
            db.close()  # the server opens its own connection per request; do not hold the file
            srv = server.make_server(a.db, a.host, a.port)
            print(f"dashboard: http://{a.host}:{a.port}/   (Ctrl+C to stop)")
            srv.serve_forever()
    except (ValueError, OSError) as e:
        sys.exit(f"error: {e}")
    except KeyboardInterrupt:
        pass
    finally:
        db.close()


if __name__ == "__main__":
    main()
