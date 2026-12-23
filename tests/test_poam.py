"""Run: python -m unittest discover -s tests -v   (jsonschema + aiosmtpd are test-only extras)"""
import csv
import io
import json
import os
import socket
import tempfile
import threading
import unittest
import unittest.mock
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from datetime import date, timedelta
from pathlib import Path

from poam import outputs, parsers, server, store
from poam.__main__ import main

ROOT = Path(__file__).resolve().parent.parent
SCAN1 = ROOT / "samples" / "checkov-scan1.sarif"       # real Checkov output, insecure template
SCAN2 = ROOT / "samples" / "checkov-scan2.sarif"       # real Checkov output, after remediation
PROWLER = ROOT / "samples" / "prowler-ocsf-sample.json"  # hand-built to Prowler's documented OCSF layout


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dbfile = os.path.join(self.tmp.name, "poam.db")
        self.db = store.connect(self.dbfile)
        self.addCleanup(self.db.close)

    def ingest(self, path, scope="demo", **kw):
        source, findings = parsers.load(path)
        return store.ingest(self.db, findings, source, scope, **kw)

    def by_rule(self, rule):
        return next(p for p in store.rows(self.db) if p["finding_id"] == rule)


class Parsing(Base):
    def test_sarif_real_checkov_output(self):
        source, findings = parsers.load(SCAN1)
        self.assertEqual(source, "checkov")
        self.assertEqual(len(findings), 22)
        ssh = next(f for f in findings if f["rule_id"] == "CKV_AWS_24")
        self.assertEqual((ssh["controls"], ssh["severity"], ssh["mapping_basis"]), (["SC-7", "AC-17"], "CRITICAL", "rule"))
        self.assertTrue(all(f["controls"] for f in findings), "every demo finding maps to a control")

    def test_prowler_uses_scanner_nist_mapping_and_skips_pass_and_muted(self):
        source, findings = parsers.load(PROWLER)
        self.assertEqual(source, "prowler")
        self.assertEqual([f["rule_id"] for f in findings], ["iam_root_mfa_enabled", "s3_bucket_server_access_logging_enabled"])
        self.assertEqual(findings[0]["controls"], ["AC-2(1)", "AC-3(2)", "IA-2(1)", "IA-2(2)"])
        self.assertEqual(findings[1]["controls"], ["AU-12", "AU-2", "AU-3(1)"])
        self.assertEqual((findings[0]["severity"], findings[0]["mapping_basis"]), ("CRITICAL", "scanner"))

    def test_keyword_fallback_and_unmapped_are_labelled(self):
        sarif = {"runs": [{"tool": {"driver": {"name": "Trivy", "rules": [
            {"id": "CVE-2024-0001", "shortDescription": {"text": "openssl: buffer overflow"}, "properties": {"security-severity": "9.8"}},
            {"id": "X1", "shortDescription": {"text": "Something exotic"}}]}},
            "results": [{"ruleId": "CVE-2024-0001", "level": "error", "message": {"text": "m"}},
                        {"ruleId": "X1", "level": "warning", "message": {"text": "m"}}]}]}
        p = Path(self.tmp.name) / "t.sarif"
        p.write_text(json.dumps(sarif))
        source, (cve, exotic) = parsers.load(p)
        self.assertEqual(source, "trivy")
        self.assertEqual((cve["controls"], cve["mapping_basis"], cve["severity"]), (["SI-2", "RA-5"], "keyword", "CRITICAL"))
        self.assertEqual((exotic["controls"], exotic["mapping_basis"], exotic["severity"]), ([], "unmapped", "MEDIUM"))
        self.ingest(p)
        self.assertEqual(self.by_rule("X1")["control_id"], "UNMAPPED")  # never a silent default control

    def test_garbage_input_is_rejected_not_treated_as_clean_scan(self):
        for body in ('{"hello": 1}', '[]x', '{"runs": []}', '[{"a": 1}]'):
            p = Path(self.tmp.name) / "bad.json"
            p.write_text(body)
            with self.assertRaises(ValueError):
                parsers.load(p)


class Lifecycle(Base):
    def test_create_then_rescan_makes_no_duplicates(self):
        self.assertEqual(len(self.ingest(SCAN1)["created"]), 22)
        r = self.ingest(SCAN1)
        self.assertEqual((len(r["created"]), r["unchanged"]), (0, 22))
        self.assertEqual(len(store.rows(self.db)), 22)

    def test_sla_deadlines_including_critical(self):
        today = date(2026, 1, 1)
        self.ingest(SCAN1, today=today)
        want = {"CKV_AWS_24": 15, "CKV_AWS_16": 30, "CKV_AWS_18": 90, "CKV_AWS_23": 180}  # CRITICAL/HIGH/MEDIUM/LOW
        for rule, days in want.items():
            self.assertEqual(self.by_rule(rule)["scheduled_completion"], (today + timedelta(days=days)).isoformat(), rule)

    def test_remediated_findings_auto_close_and_regressions_reopen(self):
        self.ingest(SCAN1)
        r = self.ingest(SCAN2)
        self.assertEqual((len(r["closed"]), r["unchanged"]), (9, 13))
        ssh = self.by_rule("CKV_AWS_24")
        self.assertEqual((ssh["status"], ssh["date_closed"]), ("CLOSED", date.today().isoformat()))
        r = self.ingest(SCAN1)  # the fix is reverted
        self.assertEqual((len(r["reopened"]), len(r["created"])), (9, 0))
        self.assertEqual(self.by_rule("CKV_AWS_24")["status"], "OPEN")
        events = [h["event"] for h in store.history(self.db, ssh["id"])]
        self.assertEqual(events, ["CREATED", "AUTO_CLOSED", "REOPENED"])

    def test_auto_close_stays_inside_source_and_scope(self):
        self.ingest(SCAN1, scope="app-a")
        self.ingest(SCAN1, scope="app-b")
        self.ingest(PROWLER, scope="app-a")
        r = self.ingest(SCAN2, scope="app-a")
        self.assertEqual(len(r["closed"]), 9)
        self.assertEqual(sum(p["status"] == "CLOSED" for p in store.rows(self.db)), 9)

    def test_partial_scan_flag_closes_nothing(self):
        self.ingest(SCAN1)
        self.assertEqual(self.ingest(SCAN2, auto_close=False)["closed"], [])

    def test_human_decisions_survive_rescans(self):
        self.ingest(SCAN1)
        accepted, fp = self.by_rule("CKV_AWS_16"), self.by_rule("CKV_AWS_24")
        store.update(self.db, accepted["id"], status="RISK_ACCEPTED", note="dev only")
        store.update(self.db, fp["id"], status="FALSE_POSITIVE", note="bastion")
        self.ingest(SCAN1)   # still reported: not reopened
        self.ingest(SCAN2)   # CKV_AWS_24 gone: a false-positive is not turned into CLOSED
        self.assertEqual(self.by_rule("CKV_AWS_16")["status"], "RISK_ACCEPTED")
        self.assertEqual(self.by_rule("CKV_AWS_24")["status"], "FALSE_POSITIVE")

    def test_update_validation_and_history(self):
        self.ingest(SCAN1)
        pid = self.by_rule("CKV_AWS_16")["id"]
        with self.assertRaises(ValueError):
            store.update(self.db, pid, status="RISK_ACCEPTED")          # no justification
        with self.assertRaises(ValueError):
            store.update(self.db, pid, status="DONE")
        with self.assertRaises(ValueError):
            store.update(self.db, pid, due="next week")
        with self.assertRaises(ValueError):
            store.update(self.db, 9999, status="CLOSED")
        store.update(self.db, pid, status="IN_PROGRESS", owner="DBA team", due="2027-02-01", note="ticket OPS-1")
        p = self.by_rule("CKV_AWS_16")
        self.assertEqual((p["status"], p["responsible_party"], p["scheduled_completion"]), ("IN_PROGRESS", "DBA team", "2027-02-01"))
        self.assertIn("OPS-1", store.history(self.db, pid)[-1]["detail"])

    def test_overdue_flag(self):
        self.ingest(SCAN1, today=date(2020, 1, 1))
        self.assertTrue(all(p["overdue"] for p in store.rows(self.db)))


class Outputs(Base):
    def test_csv_has_original_columns_and_blocks_formula_injection(self):
        self.ingest(SCAN1)
        text = outputs.to_csv(store.rows(self.db) + [dict(store.rows(self.db)[0], title="=HYPERLINK(1)")])
        got = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(len(got), 23)
        original = {"poam_id", "control_id", "status", "risk_rating", "title", "description", "resource",
                    "scheduled_completion", "milestone_1", "responsible_party", "date_identified"}
        self.assertLessEqual(original, set(got[0]))
        self.assertEqual(got[-1]["title"], "'=HYPERLINK(1)")

    def test_oscal_export_validates_against_official_nist_schema(self):
        import jsonschema
        text = (ROOT / "tests" / "oscal_poam_schema.json").read_text(encoding="utf-8")
        # Python's re has no \p{L}/\p{N}; swap in the equivalent classes for the schema's one token pattern.
        schema = json.loads(text.replace("\\\\p{L}", "[^\\\\W\\\\d_]").replace("\\\\p{N}", "\\\\d"))
        validator = jsonschema.Draft7Validator(schema)
        with self.assertRaises(ValueError):
            outputs.to_oscal([])
        self.ingest(SCAN1)
        self.ingest(PROWLER)
        self.ingest(SCAN2)
        doc = outputs.to_oscal(store.rows(self.db))
        self.assertEqual([e.message for e in validator.iter_errors(doc)], [])
        self.assertEqual(len(doc["plan-of-action-and-milestones"]["poam-items"]), 24)
        again = outputs.to_oscal(store.rows(self.db))
        self.assertEqual(doc["plan-of-action-and-milestones"]["poam-items"], again["plan-of-action-and-milestones"]["poam-items"])

    def test_alert_only_for_critical_high_and_is_delivered_over_smtp(self):
        from aiosmtpd.controller import Controller
        from aiosmtpd.handlers import Message

        inbox = []

        class Sink(Message):
            def handle_message(self, message):
                inbox.append(message)

        self.ingest(SCAN1)
        poams = store.rows(self.db)
        outbox = os.path.join(self.tmp.name, "outbox")
        self.assertIsNone(outputs.alert([p for p in poams if p["risk_rating"] in ("MEDIUM", "LOW")], outbox))
        with socket.socket() as s:  # aiosmtpd cannot bind port 0 itself
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        smtp = Controller(Sink(), hostname="127.0.0.1", port=port)
        smtp.start()
        self.addCleanup(smtp.stop)
        env = {"SMTP_HOST": "127.0.0.1", "SMTP_PORT": str(port), "ALERT_TO": "isso@example.org"}
        with unittest.mock.patch.dict(os.environ, env):
            eml = outputs.alert(poams, outbox)
        self.assertTrue(eml.exists())
        self.assertEqual(len(inbox), 1)
        self.assertEqual(inbox[0]["To"], "isso@example.org")
        self.assertIn("13 new CRITICAL/HIGH", inbox[0]["Subject"])
        body = inbox[0].get_payload(decode=True).decode()
        self.assertIn("SC-7, AC-17", body)
        self.assertNotIn("[MEDIUM]", body)


class ApiAndCli(Base):
    def get(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}") as r:
            return r.status, r.headers["Content-Type"], r.read().decode()

    def test_api_and_dashboard(self):
        self.ingest(SCAN1)
        self.ingest(SCAN2)
        srv = server.make_server(self.dbfile, port=0)
        self.port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.assertEqual(srv.server_address[0], "127.0.0.1")  # not exposed to the network by default
        self.assertEqual(len(json.loads(self.get("/api/poams")[2])), 22)
        self.assertEqual(len(json.loads(self.get("/api/poams?status=CLOSED")[2])), 9)
        self.assertTrue(all(p["risk_rating"] == "CRITICAL" for p in json.loads(self.get("/api/poams?risk=CRITICAL")[2])))
        s = json.loads(self.get("/api/summary")[2])
        self.assertEqual((s["total"], s["active"], s["by_status"]["CLOSED"]), (22, 13, 9))
        self.assertIn("text/html", self.get("/")[1])
        self.assertIn("poam_id,control_id", self.get("/api/export.csv")[2])
        self.assertIn("plan-of-action-and-milestones", self.get("/api/export.oscal.json")[2])
        self.assertTrue(json.loads(self.get("/api/history")[2]))
        with self.assertRaises(urllib.error.HTTPError) as e:
            self.get("/api/nope")
        self.assertEqual(e.exception.code, 404)

    def cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            main(["--db", self.dbfile, *args])
        return out.getvalue()

    def test_cli_end_to_end(self):
        outbox = os.path.join(self.tmp.name, "outbox")
        self.assertIn("22 created", self.cli("ingest", str(SCAN1), "--scope", "demo", "--outbox", outbox))
        self.assertIn("9 auto-closed", self.cli("ingest", str(SCAN2), "--scope", "demo", "--outbox", outbox))
        self.assertEqual(len(os.listdir(outbox)), 1)  # second run created nothing new, so no second alert
        self.assertEqual(self.cli("list", "--status", "CLOSED").count("POAM-"), 9)
        self.cli("update", "POAM-0010", "--status", "RISK_ACCEPTED", "--note", "accepted by AO")
        self.assertIn("accepted by AO", self.cli("history", "10"))
        with self.assertRaises(SystemExit):
            self.cli("update", "POAM-0011", "--status", "RISK_ACCEPTED")
        with self.assertRaises(SystemExit):
            self.cli("ingest", os.path.join(self.tmp.name, "missing.sarif"), "--scope", "demo")
        csv_path, oscal_path = (os.path.join(self.tmp.name, "x", n) for n in ("p.csv", "p.json"))
        self.cli("export", "--csv", csv_path, "--oscal", oscal_path)
        self.assertTrue(os.path.getsize(csv_path) and os.path.getsize(oscal_path))


if __name__ == "__main__":
    unittest.main()


class TrivyRunner(unittest.TestCase):
    def pick(self, have, docker_up=True, os_name="nt"):
        from poam import trivy
        with unittest.mock.patch.object(trivy.shutil, "which", lambda n: n if n in have else None), \
             unittest.mock.patch.object(trivy.subprocess, "run", lambda *a, **k: unittest.mock.Mock(returncode=0 if docker_up else 1)), \
             unittest.mock.patch.object(trivy.os, "name", os_name):
            return trivy.pick_runner()

    def test_runner_order_native_then_docker_then_wsl(self):
        self.assertEqual(self.pick({"trivy", "docker", "wsl"}), "native")
        self.assertEqual(self.pick({"docker", "wsl"}), "docker")
        self.assertEqual(self.pick({"wsl"}), "wsl")

    def test_docker_installed_but_not_running_falls_back_to_wsl(self):
        self.assertEqual(self.pick({"docker", "wsl"}, docker_up=False), "wsl")

    def test_no_runner_is_an_error_not_a_clean_scan(self):
        with self.assertRaises(OSError):
            self.pick(set())
        with self.assertRaises(OSError):
            self.pick({"wsl"}, os_name="posix")

    @unittest.skipUnless(os.name == "nt", "Windows path translation")
    def test_windows_path_to_wsl_path(self):
        from poam import trivy
        self.assertEqual(trivy.wsl_path(r"C:\src\My Infra"), "/mnt/c/src/My Infra")


if __name__ == "__main__":
    unittest.main()
