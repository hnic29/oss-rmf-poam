"""Turn scanner output (SARIF or Prowler JSON-OCSF) into normalized findings with NIST 800-53 controls."""
import json
import re
from pathlib import Path

MAPPING_FILE = Path(__file__).resolve().parent.parent / "mappings" / "controls.json"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SARIF_LEVEL = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}
PROWLER_NIST_KEY = "NIST-800-53-Revision-5"


def load(path, mapping_file=MAPPING_FILE):
    """Return (source, findings). Format is detected from the JSON shape."""
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    mapping = json.loads(Path(mapping_file).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("runs"), list) and data["runs"]:
        source, findings = _sarif(data)
    elif isinstance(data, list) and all(isinstance(x, dict) and "finding_info" in x for x in data):
        source, findings = "prowler", _prowler(data)
    else:
        # Refusing here matters: an unreadable scan must not look like "zero findings" and close every POAM.
        raise ValueError(f"{path}: not SARIF (object with 'runs') and not Prowler JSON-OCSF (array of findings)")
    for f in findings:
        _apply_mapping(f, mapping)
    return source, findings


def _sarif(data):
    grouped = {}
    for run in data["runs"]:
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            if res.get("kind") == "pass" or res.get("suppressions"):
                continue
            rule_id = res.get("ruleId", "UNKNOWN")
            rule = rules.get(rule_id, {})
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            uri = loc.get("artifactLocation", {}).get("uri", "")
            line = loc.get("region", {}).get("startLine")
            # One POAM per rule per file: line numbers move on every edit and would break dedupe.
            f = grouped.setdefault((rule_id, uri), {
                "key": f"{rule_id}|{uri}", "rule_id": rule_id, "uri": uri, "lines": [],
                "title": (rule.get("shortDescription") or {}).get("text") or res.get("message", {}).get("text", rule_id),
                "description": res.get("message", {}).get("text", ""),
                "remediation": rule.get("helpUri", ""),
                "severity": _sarif_severity(rule, res), "controls": [],
            })
            if line and line not in f["lines"]:
                f["lines"].append(line)
    findings = list(grouped.values())
    for f in findings:
        lines = ", ".join(str(n) for n in sorted(f.pop("lines")))
        uri = f.pop("uri") or "(scan root)"
        f["resource"] = f"{uri} line {lines}" if lines else uri
    name = data["runs"][0].get("tool", {}).get("driver", {}).get("name", "sarif")
    return name.lower(), findings


def _sarif_severity(rule, res):
    score = (rule.get("properties") or {}).get("security-severity")
    try:
        score = float(score)
        return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
    except (TypeError, ValueError):
        level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
        return SARIF_LEVEL.get(level, "MEDIUM")


def _prowler(data):
    findings = []
    for x in data:
        if x.get("status_code") != "FAIL" or x.get("status") == "Suppressed":
            continue
        check = x.get("metadata", {}).get("event_code", "UNKNOWN")
        res = (x.get("resources") or [{}])[0]
        resource = res.get("uid") or res.get("name") or "Unknown"
        sev = str(x.get("severity", "")).upper()
        ids = (x.get("unmapped", {}).get("compliance") or {}).get(PROWLER_NIST_KEY, [])
        info = x.get("finding_info", {})
        findings.append({
            "key": f"{check}|{resource}", "rule_id": check, "resource": resource,
            "title": info.get("title", check),
            "description": x.get("status_detail") or info.get("desc", ""),
            "remediation": (x.get("remediation") or {}).get("desc", ""),
            "severity": sev if sev in SEVERITIES else "LOW",
            "controls": sorted({c for c in map(_prowler_control, ids) if c}),
        })
    return findings


def _prowler_control(req_id):
    """'ac_2_1' -> 'AC-2(1)', 'ac_2_3_a' -> 'AC-2(3)', 'sc_7' -> 'SC-7'."""
    m = re.fullmatch(r"([a-z]{2})_(\d+)((?:_\w+)*)", req_id)
    if not m:
        return None
    control = f"{m[1].upper()}-{m[2]}"
    enh = next((p for p in m[3].split("_") if p.isdigit()), None)
    return f"{control}({enh})" if enh else control


def _apply_mapping(f, mapping):
    """Fill controls and severity from mappings/controls.json; record how the controls were decided."""
    rule = mapping.get("rules", {}).get(f["rule_id"], {})
    if rule.get("severity") in SEVERITIES:
        f["severity"] = rule["severity"]
    if f["controls"]:
        f["mapping_basis"] = "scanner"
    elif rule.get("controls"):
        f["controls"], f["mapping_basis"] = rule["controls"], "rule"
    else:
        text = f"{f['rule_id']} {f['title']}".lower()
        hit = next((k for k in mapping.get("keywords", []) if any(w in text for w in k["match"])), None)
        f["controls"], f["mapping_basis"] = (hit["controls"], "keyword") if hit else ([], "unmapped")
