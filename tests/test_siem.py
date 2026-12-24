import io

from app import app, safe_cell
from detector import analyse, severity
from parser import parse_log


def ssh(minute, result="Failed", ip="203.0.113.5"):
    return f"Dec 23 10:{minute:02d}:00 host sshd[1]: {result} password for root from {ip} port 22 ssh2"


def names(lines):
    return [a["name"] for r in analyse(parse_log("\n".join(lines))[0]) for a in r["alerts"]]


def web(path):
    return f'198.51.100.1 - - [23/Dec/2026:10:00:00 +0530] "GET {path} HTTP/1.1" 200 1'


def test_fast_failures_are_brute_force():
    assert "SSH brute force" in names([ssh(m) for m in range(5)])


def test_slow_failures_are_not_brute_force():
    assert names([ssh(m * 10) for m in range(5)]) == []


def test_login_after_brute_force_is_flagged():
    lines = [ssh(m) for m in range(5)] + [ssh(6, "Accepted")]
    assert "Successful login from brute-force IP" in names(lines)


def test_login_before_brute_force_is_not_flagged():
    lines = [ssh(0, "Accepted")] + [ssh(m) for m in range(1, 6)]
    assert "Successful login from brute-force IP" not in names(lines)


def test_web_attacks():
    assert names([web("/a?id=1+UNION+SELECT+1")]) == ["SQL injection attempt"]
    assert names([web("/a?q=%3Cscript%3E")]) == ["Cross-site scripting attempt"]
    assert names([web("/a?f=../../etc/passwd")]) == ["Directory traversal attempt"]
    assert names([web("/about")]) == []


def test_severity_boundaries():
    assert [severity(s) for s in (29, 30, 60, 80)] == ["Low", "Medium", "High", "Critical"]


def test_csv_formula_is_neutralised():
    assert safe_cell("=1+1") == "'=1+1"


def test_upload_history_and_report(tmp_path):
    app.config["DATABASE"] = str(tmp_path / "test.db")
    client = app.test_client()
    data = "\n".join(ssh(m) for m in range(5)).encode()
    response = client.post("/", data={"logfile": (io.BytesIO(data), "a.log")})
    assert response.status_code == 302
    assert b"SSH brute force" in client.get("/scan/1").data
    assert b"T1110" in client.get("/scan/1/report.csv").data
    assert b"a.log" in client.get("/").data
    assert client.get("/scan/99").status_code == 404


def test_upload_with_ai_model_saves(tmp_path):
    """With 10+ IPs the model runs, and its results must still save."""
    app.config["DATABASE"] = str(tmp_path / "test.db")
    data = "\n".join(ssh(0, ip=f"192.0.2.{i}") for i in range(12)).encode()
    response = app.test_client().post("/", data={"logfile": (io.BytesIO(data), "b.log")})
    assert response.status_code == 302


def test_block_unblock_and_script(tmp_path):
    app.config["DATABASE"] = str(tmp_path / "test.db")
    client = app.test_client()
    data = "\n".join(ssh(m) for m in range(5)).encode()
    client.post("/", data={"logfile": (io.BytesIO(data), "a.log")})
    client.post("/scan/1/block", data={"ip": "203.0.113.5"})
    assert b"-s 203.0.113.5 -j DROP" in client.get("/block_ips.sh").data
    client.post("/scan/1/unblock", data={"ip": "203.0.113.5"})
    assert b"203.0.113.5" not in client.get("/block_ips.sh").data
    for bad in ("127.0.0.1", "192.168.1.1", "1.2.3.4; rm -rf /"):
        client.post("/scan/1/block", data={"ip": bad})
    assert b"-j DROP" not in client.get("/block_ips.sh").data
    other = client.post("/scan/1/block", data={"ip": "203.0.113.5"},
                        headers={"Origin": "http://evil.example"})
    assert other.status_code == 403


def test_admin_adds_analyst_who_cannot_manage_users(tmp_path):
    app.config.update(DATABASE=str(tmp_path / "test.db"), LOGIN_REQUIRED=True)
    admin, analyst = app.test_client(), app.test_client()
    assert admin.get("/").headers["Location"].endswith("/login")
    admin.post("/login", data={"username": "admin", "password": "admin-pass-1"})
    admin.post("/users", data={"username": "ravi", "password": "analyst-pass"})
    assert b"ravi" in admin.get("/users").data

    wrong = analyst.post("/login", data={"username": "ravi", "password": "nope-nope"})
    assert b"Wrong username or password" in wrong.data
    analyst.post("/login", data={"username": "ravi", "password": "analyst-pass"})
    assert analyst.get("/").status_code == 200
    assert analyst.get("/users").status_code == 403
    assert analyst.post("/users", data={"username": "eve", "password": "12345678"}).status_code == 403

    admin.post("/users/2/delete")
    assert analyst.get("/").status_code == 302


def test_old_admin_password_still_works(tmp_path):
    import auth
    import storage
    from werkzeug.security import generate_password_hash
    path = str(tmp_path / "old.db")
    db = storage.connect(path)
    with db:
        db.execute("CREATE TABLE admin (id INTEGER PRIMARY KEY, password TEXT)")
        db.execute("INSERT INTO admin VALUES (1, ?)", (generate_password_hash("old-password"),))
    db.close()
    assert auth.check(path, "admin", "old-password")


def test_live_monitor(tmp_path):
    log = tmp_path / "live.log"
    log.write_text("\n".join(ssh(m) for m in range(5)))
    app.config.update(DATABASE=str(tmp_path / "test.db"), LIVE_LOG=str(log))
    client = app.test_client()
    assert client.get("/live/data").get_json()["results"][0]["severity"] == "High"
    assert client.post("/live/save").status_code == 302
    app.config["LIVE_LOG"] = "live/live.log"


def test_blocking_removes_the_alert(tmp_path):
    log = tmp_path / "live.log"
    log.write_text("\n".join(ssh(m) for m in range(5)))
    app.config.update(DATABASE=str(tmp_path / "test.db"), LIVE_LOG=str(log))
    client = app.test_client()
    client.post("/live/save")
    assert b"SSH brute force" in client.get("/scan/1").data
    assert client.post("/live/block", data={"ip": "203.0.113.5"}).status_code == 200
    assert b"SSH brute force" not in client.get("/scan/1").data
    assert client.get("/live/data").get_json()["results"] == []
    client.post("/unblock", data={"ip": "203.0.113.5"})
    assert b"SSH brute force" in client.get("/scan/1").data
    assert client.post("/live/block", data={"ip": "127.0.0.1"}).status_code == 400
    app.config["LIVE_LOG"] = "live/live.log"


def test_evasion_tricks_are_caught():
    assert names([web("/a?id=1/**/UNION/**/SELECT/**/1")]) == ["SQL injection attempt"]
    assert names([web("/a?q=%253Cscript%253E")]) == ["Cross-site scripting attempt"]


def test_json_and_pdf_reports(tmp_path):
    app.config["DATABASE"] = str(tmp_path / "test.db")
    client = app.test_client()
    data = "\n".join(ssh(m) for m in range(5)).encode()
    client.post("/", data={"logfile": (io.BytesIO(data), "ಲಾಗ್.log")})
    finding = client.get("/scan/1/report.json").get_json()["findings"][0]
    assert finding["alerts"][0]["owasp"].startswith("A07") and finding["status"] == "open"
    assert client.get("/scan/1/report.pdf").data.startswith(b"%PDF")


def test_oversized_upload_is_rejected():
    big = io.BytesIO(b"x" * (6 * 1024 * 1024))
    assert app.test_client().post("/", data={"logfile": (big, "big.log")}).status_code == 413


def test_slow_brute_force():
    assert names([ssh(m * 2) for m in range(12)]) == ["Slow SSH brute force"]


def test_windows_logon_events():
    text = open("sample_logs/windows_sample.csv", encoding="utf-8").read()
    events, skipped = parse_log(text)
    assert (len(events), skipped) == (14, 0)
    top = analyse(events)[0]
    assert [a["name"] for a in top["alerts"]] == ["Windows logon brute force",
                                                   "Successful login from brute-force IP"]


def test_case_management_and_audit(tmp_path):
    app.config.update(DATABASE=str(tmp_path / "t.db"), LOGIN_REQUIRED=True)
    client = app.test_client()
    client.post("/login", data={"username": "admin", "password": "admin-pass-1"})
    data = "\n".join(ssh(m) for m in range(5)).encode()
    client.post("/", data={"logfile": (io.BytesIO(data), "a.log")})
    bad = client.post("/scan/1/case", data={"ip": "203.0.113.5", "status": "Deleted"})
    assert bad.status_code == 400
    client.post("/scan/1/case", data={"ip": "203.0.113.5", "status": "False positive", "note": "lab test"})
    assert b"Closed cases (1)" in client.get("/scan/1").data
    finding = client.get("/scan/1/report.json").get_json()["findings"][0]
    assert finding["case"]["analyst"] == "admin"
    log = client.get("/audit").data
    assert b"Updated case" in log and b"Signed in" in log


def test_custom_rules_and_whitelist(tmp_path):
    app.config.update(DATABASE=str(tmp_path / "t.db"), LOGIN_REQUIRED=True)
    client = app.test_client()
    client.post("/login", data={"username": "admin", "password": "admin-pass-1"})
    rules = {"brute_threshold": "3", "window_minutes": "5", "slow_threshold": "10",
             "slow_window_minutes": "60", "scan_threshold": "10", "whitelist": "203.0.113.5"}
    assert b"Saved" in client.post("/settings", data=rules).data
    assert b"Not a valid IP" in client.post("/settings", data=dict(rules, whitelist="abc")).data
    import soc
    events = parse_log("\n".join(ssh(m) for m in range(5)))[0]
    assert analyse(events, soc.get_settings(app.config["DATABASE"]))[0]["alerts"] == []
    assert analyse(events, {"brute_threshold": 3})[0]["alerts"]


def test_account_lockout(tmp_path):
    app.config.update(DATABASE=str(tmp_path / "t.db"), LOGIN_REQUIRED=True)
    client = app.test_client()
    client.post("/login", data={"username": "admin", "password": "admin-pass-1"})
    client.post("/logout")
    for _ in range(5):
        client.post("/login", data={"username": "admin", "password": "wrong-pass"})
    locked = client.post("/login", data={"username": "admin", "password": "admin-pass-1"})
    assert b"Too many wrong passwords" in locked.data


def test_notification_sent_once_for_critical(monkeypatch):
    import notify
    sent = []
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "x")
    monkeypatch.setattr(notify, "deliver", sent.append)
    monkeypatch.setattr(notify.threading, "Thread",
                        lambda target, args, daemon: type("T", (), {"start": lambda self: target(*args)})())
    notify._sent.clear()
    results = [{"ip": "203.0.113.9", "score": 90, "severity": "Critical", "alerts": [{"name": "X"}]}]
    notify.critical_alerts(results)
    notify.critical_alerts(results)
    assert len(sent) == 1


def test_country_without_database(monkeypatch):
    from geo import country
    monkeypatch.delenv("GEOIP_DB", raising=False)
    assert country("192.168.1.1") == "Private/reserved"
    assert country("8.8.8.8") == "Not configured"


def test_face_is_a_second_step(tmp_path, monkeypatch):
    import face
    monkeypatch.setattr(face, "embedding", lambda picture: [1.0, 0.0] if picture == "me" else [0.0, 1.0])
    app.config.update(DATABASE=str(tmp_path / "t.db"), LOGIN_REQUIRED=True)
    client = app.test_client()
    login = {"username": "admin", "password": "admin-pass-1"}
    client.post("/login", data=login)
    enrol = {"password": "admin-pass-1", "consent": True, "images": ["me"] * 3}
    assert client.post("/face", json=dict(enrol, password="wrong")).status_code == 401
    assert client.post("/face", json=enrol).get_json() == {"ok": True}
    client.post("/logout")

    assert client.post("/login", data=login).headers["Location"].endswith("/face/verify")
    assert client.get("/").headers["Location"].endswith("/login")   # not signed in yet
    assert client.post("/face/verify", json={"image": "someone else"}).status_code == 401
    assert client.get("/").status_code == 302
    assert client.post("/face/verify", json={"image": "me"}).get_json()["redirect"] == "/"
    assert client.get("/").status_code == 200


def test_face_check_needs_the_password_first(tmp_path):
    app.config.update(DATABASE=str(tmp_path / "t.db"), LOGIN_REQUIRED=True)
    response = app.test_client().post("/face/verify", json={"image": "me"})
    assert response.get_json() == {"redirect": "/login"}
