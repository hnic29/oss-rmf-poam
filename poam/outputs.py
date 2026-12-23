"""POAM outputs: CSV, OSCAL POA&M JSON, and the email alert for new CRITICAL/HIGH items."""
import csv
import io
import os
import smtplib
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

CSV_FIELDS = ["poam_id", "control_id", "mapping_basis", "status", "risk_rating", "title", "description",
              "resource", "remediation", "scheduled_completion", "milestone_1", "responsible_party",
              "date_identified", "last_seen", "date_closed", "overdue", "source", "scope", "finding_id"]
OSCAL_VERSION = "1.1.2"
OSCAL_STATUS = {"OPEN": "open", "IN_PROGRESS": "remediating", "RISK_ACCEPTED": "deviation-approved",
                "FALSE_POSITIVE": "closed", "CLOSED": "closed"}
NS = uuid.UUID("6f0e2c1a-8a57-4a0e-9a41-0d6a3f0f9a11")  # fixed namespace: re-exports keep the same UUIDs
PROP_NS = "https://github.com/oss-rmf-poam/ns"


def to_csv(poams):
    out = io.StringIO()
    # Scanner text is untrusted; a leading = + - @ would run as a formula when the CSV is opened in Excel.
    safe = [{k: "'" + v if isinstance(v, str) and v[:1] in "=+-@" else v for k, v in p.items()} for p in poams]
    w = csv.DictWriter(out, fieldnames=CSV_FIELDS, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    w.writerows(safe)
    return out.getvalue()


def _dt(day):
    return f"{day}T00:00:00Z"


def to_oscal(poams):
    """OSCAL 1.1.2 plan-of-action-and-milestones: one observation + risk + poam-item per POAM."""
    if not poams:
        raise ValueError("OSCAL POA&M needs at least one POAM (the schema forbids an empty poam-items list)")
    system = os.environ.get("POAM_SYSTEM_ID", "oss-rmf-poam")
    observations, risks, items = [], [], []
    for p in poams:
        u = {k: str(uuid.uuid5(NS, f"{k}:{p['fingerprint']}")) for k in ("obs", "risk", "item")}
        observations.append({
            "uuid": u["obs"], "title": p["title"],
            "description": p["description"] or p["title"], "methods": ["TEST"],
            "collected": _dt(p["date_identified"]),
            "subjects": [{"subject-uuid": str(uuid.uuid5(NS, "res:" + p["resource"])), "type": "resource",
                          "title": p["resource"]}],
        })
        risks.append({
            "uuid": u["risk"], "title": p["title"], "description": p["description"] or p["title"],
            "statement": f"{p['risk_rating']} risk reported by {p['source']} ({p['finding_id']}) on {p['resource']}.",
            "status": OSCAL_STATUS[p["status"]], "deadline": _dt(p["scheduled_completion"]),
            "related-observations": [{"observation-uuid": u["obs"]}],
        })
        items.append({
            "uuid": u["item"], "title": f"{p['poam_id']}: {p['title']}", "description": p["milestone_1"],
            "props": [{"name": "poam-id", "ns": PROP_NS, "value": p["poam_id"]},
                      {"name": "risk-rating", "ns": PROP_NS, "value": p["risk_rating"]},
                      {"name": "status", "ns": PROP_NS, "value": p["status"]},
                      {"name": "responsible-party", "ns": PROP_NS, "value": p["responsible_party"]}]
                     + [{"name": "control-id", "ns": PROP_NS, "value": c.strip()} for c in p["control_id"].split(",")],
            "related-observations": [{"observation-uuid": u["obs"]}],
            "related-risks": [{"risk-uuid": u["risk"]}],
        })
    doc = {
        "uuid": str(uuid.uuid5(NS, "poam:" + system)),
        "metadata": {"title": f"Plan of Action and Milestones: {system}",
                     "last-modified": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     "version": datetime.now(timezone.utc).strftime("%Y%m%d.%H%M%S"),
                     "oscal-version": OSCAL_VERSION},
        "system-id": {"identifier-type": "https://ietf.org/rfc/rfc4122", "id": str(uuid.uuid5(NS, "sys:" + system))},
        "observations": observations, "risks": risks, "poam-items": items,
    }
    return {"plan-of-action-and-milestones": doc}


def alert(new_poams, outbox="outbox"):
    """One digest email for new CRITICAL/HIGH POAMs. Always saved as .eml; sent too when SMTP_HOST is set."""
    urgent = [p for p in new_poams if p["risk_rating"] in ("CRITICAL", "HIGH")]
    if not urgent:
        return None
    msg = EmailMessage()
    controls = sorted({c.strip() for p in urgent for c in p["control_id"].split(",")})
    msg["Subject"] = f"[POAM] {len(urgent)} new CRITICAL/HIGH item(s): {', '.join(controls)}"[:200]
    msg["From"] = os.environ.get("ALERT_FROM", "poam@localhost")
    msg["To"] = os.environ.get("ALERT_TO", "security-team@localhost")
    lines = ["New CRITICAL/HIGH POAMs were created automatically from scanner findings.", ""]
    for p in urgent:
        lines += [f"{p['poam_id']}  [{p['risk_rating']}]  {p['title']}",
                  f"  NIST control: {p['control_id']}", f"  Resource:     {p['resource']}",
                  f"  Due:          {p['scheduled_completion']}", ""]
    lines.append("Open the POAM dashboard to review and assign remediation.")
    msg.set_content("\n".join(lines))

    Path(outbox).mkdir(parents=True, exist_ok=True)
    eml = Path(outbox) / f"poam-alert-{datetime.now().strftime('%Y%m%d-%H%M%S-%f')}.eml"
    eml.write_bytes(bytes(msg))
    host = os.environ.get("SMTP_HOST")
    if host:
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "25")), timeout=30) as s:
            if os.environ.get("SMTP_USER"):  # credentials only ever go over TLS
                s.starttls()
                s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASSWORD", ""))
            s.send_message(msg)
    return eml
