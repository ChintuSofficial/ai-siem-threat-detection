"""Incident reports as structured JSON and readable PDF."""
import json

from fpdf import FPDF


def build(scan, blocked, cases=None):
    cases = cases or {}
    findings = [{"ip": r["ip"], "risk_score": r["score"], "severity": r["severity"],
                 "status": "blocked (approved)" if r["ip"] in blocked else "open",
                 "case": cases.get(r["ip"], {"status": "New", "note": "", "analyst": ""}),
                 "alerts": r["alerts"]}
                for r in scan["results"] if r["alerts"]]
    return {"scan_id": scan["id"], "file": scan["filename"], "created": scan["created"],
            "events": scan["total"], "lines_skipped": scan["skipped"], "findings": findings}


def as_json(scan, blocked, cases=None):
    return json.dumps(build(scan, blocked, cases), indent=2)


def _plain(text):
    """The built-in PDF font only supports Latin-1."""
    return str(text).encode("latin-1", "replace").decode("latin-1")


def as_pdf(scan, blocked, cases=None):
    data = build(scan, blocked, cases)
    pdf = FPDF()
    pdf.add_page()

    def line(text, size=10, style="", gap=5):
        pdf.set_font("Helvetica", style, size)
        pdf.multi_cell(0, gap, _plain(text), new_x="LMARGIN", new_y="NEXT")

    line("SIEM AI Incident Report", 16, "B", 9)
    line(f"File: {data['file']}   Scanned: {data['created']}")
    line(f"Events: {data['events']}   Lines skipped: {data['lines_skipped']}   "
         f"IPs with alerts: {len(data['findings'])}")
    if not data["findings"]:
        pdf.ln(4)
        line("No rule-based detections.")
    for f in data["findings"]:
        pdf.ln(4)
        line(f"{f['ip']}  |  {f['severity']} ({f['risk_score']}/100)  |  {f['status']}", 12, "B", 6)
        c = f["case"]
        line(f"Case: {c['status']}" + (f" ({c['analyst']})" if c["analyst"] else "")
             + (f" - {c['note']}" if c["note"] else ""))
        for a in f["alerts"]:
            tags = f"MITRE {a['mitre']}" + (f", OWASP {a['owasp']}" if a.get("owasp") else "")
            line(f"{a['name']} [{tags}]", style="B")
            line(f"Evidence: {a['evidence']}")
            line(f"Action: {a['action']}")
    return bytes(pdf.output())
