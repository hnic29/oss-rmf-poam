"""SQLite POAM store and lifecycle: create, dedupe, reopen, auto-close, manual update, audit history."""
import hashlib
import os
import sqlite3
from datetime import date, datetime, timedelta, timezone

DEFAULT_SLA = {"CRITICAL": 15, "HIGH": 30, "MEDIUM": 90, "LOW": 180}
FINAL = ("CLOSED", "RISK_ACCEPTED", "FALSE_POSITIVE")
STATUSES = ("OPEN", "IN_PROGRESS") + FINAL

SCHEMA = """
CREATE TABLE IF NOT EXISTS poams (
  id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, source TEXT, scope TEXT,
  control_id TEXT, mapping_basis TEXT, status TEXT, risk_rating TEXT, finding_id TEXT,
  title TEXT, description TEXT, resource TEXT, remediation TEXT,
  date_identified TEXT, scheduled_completion TEXT, milestone_1 TEXT,
  responsible_party TEXT, last_seen TEXT, date_closed TEXT);
CREATE TABLE IF NOT EXISTS history (
  id INTEGER PRIMARY KEY, poam_id INTEGER NOT NULL, ts TEXT NOT NULL, event TEXT NOT NULL, detail TEXT);
"""


def connect(path=None):
    db = sqlite3.connect(path or os.environ.get("POAM_DB", "poam.db"))
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def sla_days(severity):
    return int(os.environ.get(f"POAM_SLA_{severity}", DEFAULT_SLA.get(severity, 180)))


def _log(db, poam_id, event, detail=""):
    db.execute("INSERT INTO history (poam_id, ts, event, detail) VALUES (?,?,?,?)",
               (poam_id, datetime.now(timezone.utc).isoformat(timespec="seconds"), event, detail))


def ingest(db, findings, source, scope, auto_close=True, today=None):
    """Apply one complete scan. Returns {'created': [...], 'reopened': [...], 'closed': [...], 'unchanged': n}."""
    today = today or date.today()
    owner = os.environ.get("POAM_OWNER", "Security Team")
    out = {"created": [], "reopened": [], "closed": [], "unchanged": 0}
    seen = []
    for f in {f["key"]: f for f in findings}.values():
        fp = hashlib.sha256(f"{source}|{scope}|{f['key']}".encode()).hexdigest()
        seen.append(fp)
        due = (today + timedelta(days=sla_days(f["severity"]))).isoformat()
        row = db.execute("SELECT * FROM poams WHERE fingerprint=?", (fp,)).fetchone()
        if row is None:
            cur = db.execute(
                "INSERT INTO poams (fingerprint, source, scope, control_id, mapping_basis, status, risk_rating,"
                " finding_id, title, description, resource, remediation, date_identified, scheduled_completion,"
                " milestone_1, responsible_party, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, source, scope, ", ".join(f["controls"]) or "UNMAPPED", f["mapping_basis"], "OPEN",
                 f["severity"], f["rule_id"], f["title"], f["description"], f["resource"], f["remediation"],
                 today.isoformat(), due, f"Remediate: {f['title']}", owner, today.isoformat()))
            _log(db, cur.lastrowid, "CREATED", f"{source} finding {f['rule_id']} on {f['resource']}")
            out["created"].append(cur.lastrowid)
        elif row["status"] == "CLOSED":
            db.execute("UPDATE poams SET status='OPEN', date_closed=NULL, scheduled_completion=?, last_seen=?,"
                       " resource=? WHERE id=?", (due, today.isoformat(), f["resource"], row["id"]))
            _log(db, row["id"], "REOPENED", "finding reported again after closure")
            out["reopened"].append(row["id"])
        else:  # still open, or risk-accepted / false-positive: a human decision the scanner must not undo
            db.execute("UPDATE poams SET last_seen=?, resource=? WHERE id=?",
                       (today.isoformat(), f["resource"], row["id"]))
            out["unchanged"] += 1
    if auto_close:
        marks = ",".join("?" * len(seen))
        gone = db.execute(
            f"SELECT id FROM poams WHERE source=? AND scope=? AND status IN ('OPEN','IN_PROGRESS')"
            f" AND fingerprint NOT IN ({marks})", (source, scope, *seen)).fetchall()
        for row in gone:
            db.execute("UPDATE poams SET status='CLOSED', date_closed=? WHERE id=?", (today.isoformat(), row["id"]))
            _log(db, row["id"], "AUTO_CLOSED", f"no longer reported by {source} scan of {scope}")
            out["closed"].append(row["id"])
    db.commit()
    return out


def update(db, poam_id, status=None, owner=None, due=None, note=""):
    """Manual change by a person. Every change lands in the history table."""
    row = db.execute("SELECT * FROM poams WHERE id=?", (poam_id,)).fetchone()
    if row is None:
        raise ValueError(f"no POAM with id {poam_id}")
    changes = {}
    if status:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {', '.join(STATUSES)}")
        if status in ("RISK_ACCEPTED", "FALSE_POSITIVE") and not note:
            raise ValueError(f"{status} needs --note with the justification")
        changes["status"] = status
        changes["date_closed"] = date.today().isoformat() if status == "CLOSED" else None
    if owner:
        changes["responsible_party"] = owner
    if due:
        changes["scheduled_completion"] = date.fromisoformat(due).isoformat()
    if not changes and not note:
        raise ValueError("nothing to change")
    if changes:
        db.execute(f"UPDATE poams SET {', '.join(k + '=?' for k in changes)} WHERE id=?", (*changes.values(), poam_id))
    detail = "; ".join(f"{k}: {row[k]} -> {v}" for k, v in changes.items() if k != "date_closed")
    _log(db, poam_id, "UPDATED", " | ".join(x for x in (detail, note) if x))
    db.commit()


def poam_id(row_id):
    return f"POAM-{row_id:04d}"


def rows(db, status=None, risk=None, ids=None):
    """POAMs as dicts, worst and most urgent first, each with its display id and an overdue flag."""
    sql, args = "SELECT * FROM poams WHERE 1=1", []
    if status:
        sql, args = sql + " AND status=?", args + [status]
    if risk:
        sql, args = sql + " AND risk_rating=?", args + [risk]
    if ids is not None:
        sql, args = sql + f" AND id IN ({','.join('?' * len(ids))})", args + list(ids)
    order = {s: i for i, s in enumerate(DEFAULT_SLA)}
    today = date.today().isoformat()
    result = []
    for r in db.execute(sql, args):
        d = dict(r)
        d["poam_id"] = poam_id(d["id"])
        d["overdue"] = d["status"] in ("OPEN", "IN_PROGRESS") and d["scheduled_completion"] < today
        result.append(d)
    return sorted(result, key=lambda d: (d["status"] in FINAL, order.get(d["risk_rating"], 9), d["scheduled_completion"]))


def history(db, poam_row_id=None):
    sql = "SELECT * FROM history" + (" WHERE poam_id=?" if poam_row_id else "") + " ORDER BY id"
    return [dict(r) for r in db.execute(sql, (poam_row_id,) if poam_row_id else ())]
