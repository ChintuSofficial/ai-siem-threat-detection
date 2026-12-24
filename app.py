import csv
import io
import os
import time
from collections import Counter

from dotenv import load_dotenv
from flask import Flask, Response, abort, redirect, render_template, request, session, url_for

import auth
import face
import notify
import reports
import responder
import soc
import storage
from detector import analyse
from geo import country
from live import read_live
from parser import parse_log

load_dotenv()
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload limit
app.config["DATABASE"] = "siem.db"
app.config["LIVE_LOG"] = "live/live.log"
app.config["LOGIN_REQUIRED"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# SECRET_KEY comes from .env if set; otherwise a random one is generated locally.
app.secret_key = os.environ.get("SECRET_KEY") or auth.secret_key()
app.jinja_env.globals["country"] = country
LEVELS = ["Critical", "High", "Medium", "Low"]


def db():
    return app.config["DATABASE"]


def current_user():
    user_id = session.get("user_id")
    return auth.get_user(db(), user_id) if user_id else None


def audit(action, detail=""):
    user = current_user()
    soc.log(db(), user["username"] if user else "-", action, detail)


def require_admin():
    user = current_user()
    if not user or user["role"] != "admin":
        abort(403)


def get_scan(scan_id):
    return storage.get_scan(db(), scan_id) or abort(404)


@app.context_processor
def add_user_to_pages():
    return {"user": current_user()}


@app.before_request
def require_login():
    # Looked up on every request, so a removed analyst loses access at once.
    if app.config["LOGIN_REQUIRED"] and request.endpoint not in ("login", "face_verify") and not current_user():
        return redirect(url_for("login"))


@app.before_request
def same_site_only():
    """Stops other websites from submitting forms to this app."""
    origin = request.headers.get("Origin")
    if request.method == "POST" and origin and origin != request.host_url.rstrip("/"):
        abort(403)


@app.errorhandler(413)
def too_large(_):
    return "File is too large. The limit is 5 MB.", 413


# --- sign in ---
@app.route("/login", methods=["GET", "POST"])
def login():
    first, error = not auth.has_users(db()), None
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()[:30]
        password = request.form.get("password", "")
        try:
            if first:
                auth.add_user(db(), username, password, role="admin")
            if soc.is_locked(db(), username):
                error = "Too many wrong passwords. Try again in 5 minutes."
                soc.log(db(), username, "Login blocked (locked)")
            elif user_id := auth.check(db(), username, password):
                soc.clear_failures(db(), username)
                session.clear()
                if face.enrolled(db(), user_id):   # password alone is not enough
                    session["pending"] = [user_id, time.time()]
                    return redirect(url_for("face_verify"))
                session["user_id"] = user_id
                audit("Signed in")
                return redirect(url_for("home"))
            else:
                soc.record_failure(db(), username)
                soc.log(db(), username, "Failed login")
                error = "Wrong username or password."
        except ValueError as problem:
            error = str(problem)
    return render_template("login.html", first=first, error=error)


@app.post("/logout")
def logout():
    audit("Signed out")
    session.clear()
    return redirect(url_for("login"))


# --- face login ---
@app.route("/face/verify", methods=["GET", "POST"])
def face_verify():
    user_id, started = session.get("pending") or (None, 0)
    user = auth.get_user(db(), user_id) if user_id and time.time() - started < 120 else None
    if not user:
        session.pop("pending", None)
        if request.method == "POST":
            return {"redirect": url_for("login")}
        return redirect(url_for("login"))
    if request.method == "GET":
        return render_template("face_verify.html")
    key = "face:" + user["username"]
    if soc.is_locked(db(), key):
        return {"error": "Too many failed face checks. Try again in 5 minutes."}, 429
    try:
        ok = face.matches(db(), user_id, (request.get_json(silent=True) or {}).get("image"))
    except ValueError as problem:
        return {"error": str(problem)}, 400
    if not ok:
        soc.record_failure(db(), key)
        soc.log(db(), user["username"], "Failed face check")
        return {"error": "Face does not match."}, 401
    soc.clear_failures(db(), key)
    session.clear()
    session["user_id"] = user_id
    audit("Signed in", "password and face")
    return {"redirect": url_for("home")}


def password_confirmed(data):
    """Changing face settings needs the password again, so an unattended screen is not enough."""
    user = current_user()
    if not user or soc.is_locked(db(), user["username"]):
        return None
    if auth.check(db(), user["username"], str(data.get("password", ""))):
        return user
    soc.record_failure(db(), user["username"])
    return None


@app.route("/face", methods=["GET", "POST"])
def face_setup():
    user = current_user()
    if not user:
        abort(403)
    if request.method == "GET":
        return render_template("face_setup.html", enrolled=face.enrolled(db(), user["id"]),
                               ready=face.available())
    data = request.get_json(silent=True) or {}
    if not password_confirmed(data):
        return {"error": "Wrong password (5 wrong tries lock it for 5 minutes)."}, 401
    if data.get("consent") is not True:
        return {"error": "Consent is required."}, 400
    try:
        face.enrol(db(), user["id"], data.get("images") or [])
    except ValueError as problem:
        return {"error": str(problem)}, 400
    audit("Turned on face login")
    return {"ok": True}


@app.post("/face/remove")
def face_remove():
    user = password_confirmed(request.get_json(silent=True) or {})
    if not user:
        return {"error": "Wrong password."}, 401
    face.remove(db(), user["id"])
    audit("Turned off face login")
    return {"ok": True}


@app.post("/users/<int:user_id>/face/reset")
def reset_face(user_id):
    require_admin()
    target = auth.get_user(db(), user_id)
    if target and target["role"] == "analyst":
        face.remove(db(), user_id)
        audit("Reset face login", target["username"])
    return redirect(url_for("users"))


# --- admin ---
@app.route("/users", methods=["GET", "POST"])
def users():
    require_admin()
    error = None
    if request.method == "POST":
        name = request.form.get("username", "")
        try:
            auth.add_user(db(), name, request.form.get("password", ""))
            audit("Added analyst", name.strip().lower())
            return redirect(url_for("users"))
        except ValueError as problem:
            error = str(problem)
    return render_template("users.html", users=auth.list_users(db()), error=error)


@app.post("/users/<int:user_id>/delete")
def delete_user(user_id):
    require_admin()
    target = auth.get_user(db(), user_id)
    auth.delete_analyst(db(), user_id)
    if target and target["role"] == "analyst":
        face.remove(db(), user_id)
        audit("Removed analyst", target["username"])
    return redirect(url_for("users"))


@app.route("/settings", methods=["GET", "POST"])
def settings():
    require_admin()
    error = saved = None
    if request.method == "POST":
        try:
            soc.save_settings(db(), request.form)
            audit("Changed detection rules", " ".join(f"{k}={v}" for k, v in soc.get_settings(db()).items()))
            saved = True
        except ValueError as problem:
            error = str(problem)
    return render_template("settings.html", s=soc.get_settings(db()), error=error, saved=saved,
                           notifications=notify.configured())


@app.get("/audit")
def audit_log():
    require_admin()
    return render_template("audit.html", entries=soc.audit_entries(db()))


# --- dashboard ---
def timeline(results):
    """Events over time from IPs that raised alerts, in 10-second, minute or hour steps."""
    fine = Counter()
    for r in results:
        fine.update(r.get("minutes", {}))
    for length, suffix in ((14, ""), (11, ""), (8, ":00")):
        buckets = Counter()
        for when, n in fine.items():
            buckets[when[:length] + suffix] += n
        if len(buckets) <= 40:
            break
    return sorted(buckets.items())[-40:]


def page(scan=None, error=None, level=""):
    context = {"blocked": responder.blocked_ips(db()), "scan": scan, "error": error,
               "level": level, "levels": LEVELS, "statuses": soc.STATUSES,
               "history": storage.recent_scans(db())}
    if scan:
        cases = soc.cases(db(), scan["id"])
        closed = {ip for ip, c in cases.items() if c["status"] in soc.CLOSED}
        # Blocked IPs and closed cases are handled, so they leave the alert queue.
        active = [r for r in scan["results"]
                  if r["ip"] not in context["blocked"] and r["ip"] not in closed]
        context.update(
            cases=cases, active=active,
            closed=[(ip, c) for ip, c in cases.items() if c["status"] in soc.CLOSED],
            handled=sum(r["ip"] in context["blocked"] for r in scan["results"]),
            counts=Counter(r["severity"] for r in active),
            attacks=Counter(a["name"] for r in active for a in r["alerts"]).most_common(),
            timeline=timeline(scan["results"]),
            rows=[r for r in active
                  if (r["severity"] == level if level else r["alerts"] or r["unusual"])])
    return render_template("dashboard.html", **context)


def save_results(name, total, skipped, results):
    scan_id = storage.save_scan(db(), name, total, skipped, results)
    audit("Analysed log", f"{name}: {total} events")
    notify.critical_alerts(results)
    return redirect(url_for("show", scan_id=scan_id))


@app.get("/")
def home():
    return page()


@app.post("/")
def upload():
    file = request.files.get("logfile")
    if not file or not file.filename:
        return page(error="Choose a log file first.")
    events, skipped = parse_log(file.read().decode("utf-8-sig", errors="replace"))
    if not events:
        return page(error="No SSH, web server or Windows logon events were recognised.")
    return save_results(file.filename, len(events), skipped,
                        analyse(events, soc.get_settings(db())))


@app.get("/scan/<int:scan_id>")
def show(scan_id):
    return page(get_scan(scan_id), level=request.args.get("level", ""))


@app.post("/scan/<int:scan_id>/case")
def update_case(scan_id):
    scan = get_scan(scan_id)
    ip, status = request.form.get("ip", ""), request.form.get("status", "")
    if ip not in {r["ip"] for r in scan["results"]}:
        abort(400)
    try:
        soc.save_case(db(), scan_id, ip, status, request.form.get("note", ""),
                      (current_user() or {}).get("username", "-"))
    except ValueError:
        abort(400)
    audit("Updated case", f"scan {scan_id} {ip}: {status}")
    return redirect(url_for("show", scan_id=scan_id))


# --- response ---
def block_ip(ip):
    responder.block(db(), ip)
    audit("Blocked IP", ip)


def unblock_ip(ip):
    if ip in responder.blocked_ips(db()):
        responder.unblock(db(), ip)
        audit("Unblocked IP", ip)


@app.post("/scan/<int:scan_id>/<any(block, unblock):action>")
def respond(scan_id, action):
    scan = get_scan(scan_id)
    ip = request.form.get("ip", "")
    if action == "unblock":
        unblock_ip(ip)
    else:
        try:
            block_ip(ip)
        except ValueError as problem:
            return page(scan, error=str(problem))
    return redirect(url_for("show", scan_id=scan_id))


@app.post("/unblock")
def unblock_from_home():
    unblock_ip(request.form.get("ip", ""))
    return redirect(url_for("home"))


@app.get("/block_ips.sh")
def block_script():
    return Response(responder.firewall_script(responder.blocked_ips(db())), mimetype="text/plain",
                    headers={"Content-Disposition": "attachment; filename=block_ips.sh"})


# --- reports ---
def download(data, mimetype, name):
    return Response(data, mimetype=mimetype,
                    headers={"Content-Disposition": f"attachment; filename={name}"})


def safe_cell(value):
    """Stops spreadsheet programs running log text as a formula."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text


@app.get("/scan/<int:scan_id>/report.csv")
def report(scan_id):
    scan, cases = get_scan(scan_id), soc.cases(db(), scan_id)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["Source IP", "Risk score", "Severity", "Finding", "MITRE ATT&CK", "Evidence",
                     "Recommended action", "OWASP Top 10", "Case status", "Analyst", "Note"])
    for r in scan["results"]:
        case = cases.get(r["ip"], {"status": "New", "analyst": "", "note": ""})
        for a in r["alerts"]:
            writer.writerow([safe_cell(v) for v in (
                r["ip"], r["score"], r["severity"], a["name"], a["mitre"], a["evidence"],
                a["action"], a.get("owasp", ""), case["status"], case["analyst"], case["note"])])
    return download(out.getvalue(), "text/csv", f"incident_report_{scan_id}.csv")


@app.get("/scan/<int:scan_id>/report.json")
def report_json(scan_id):
    data = reports.as_json(get_scan(scan_id), responder.blocked_ips(db()), soc.cases(db(), scan_id))
    return download(data, "application/json", f"incident_report_{scan_id}.json")


@app.get("/scan/<int:scan_id>/report.pdf")
def report_pdf(scan_id):
    data = reports.as_pdf(get_scan(scan_id), responder.blocked_ips(db()), soc.cases(db(), scan_id))
    return download(data, "application/pdf", f"incident_report_{scan_id}.pdf")


# --- live ---
def live_results():
    return read_live(app.config["LIVE_LOG"], settings=soc.get_settings(db()))


@app.get("/live")
def live_page():
    return render_template("live.html")


@app.get("/live/data")
def live_data():
    results, total, _ = live_results()
    notify.critical_alerts(results)
    blocked = responder.blocked_ips(db())
    open_results = [dict(r, country=country(r["ip"])) for r in results if r["ip"] not in blocked]
    return {"results": open_results, "total": total, "blocked": len(blocked)}


@app.post("/live/block")
def live_block():
    try:
        block_ip(request.form.get("ip", ""))
    except ValueError as problem:
        return {"error": str(problem)}, 400
    return {"ok": True}


@app.post("/live/save")
def live_save():
    results, total, skipped = live_results()
    if not total:
        return page(error="No live data yet. Run simulate_attack.py first.")
    return save_results("live.log", total, skipped, results)


if __name__ == "__main__":
    app.run(debug=False)
