"""SOC workflow data: cases, audit log, detection settings and login lockout."""
import ipaddress
import time
from contextlib import closing
from datetime import datetime

from storage import connect

STATUSES = ["New", "Investigating", "Resolved", "False positive"]
CLOSED = {"Resolved", "False positive"}
DEFAULTS = {"brute_threshold": 5, "window_minutes": 5, "slow_threshold": 10,
            "slow_window_minutes": 60, "scan_threshold": 10, "whitelist": ""}
MAX_ATTEMPTS, LOCK_SECONDS = 5, 300


def _db(path):
    db = connect(path)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS cases (scan_id INTEGER, ip TEXT, status TEXT, note TEXT,
                                          analyst TEXT, updated TEXT, PRIMARY KEY (scan_id, ip));
        CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, time TEXT, user TEXT,
                                          action TEXT, detail TEXT);
        CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS attempts (username TEXT PRIMARY KEY, count INTEGER, until REAL);
    """)
    return db


def now():
    return datetime.now().strftime("%d %b %Y %H:%M:%S")


# --- cases ---
def save_case(path, scan_id, ip, status, note, analyst):
    if status not in STATUSES:
        raise ValueError("Unknown case status.")
    with closing(_db(path)) as db, db:
        db.execute("INSERT OR REPLACE INTO cases VALUES (?, ?, ?, ?, ?, ?)",
                   (scan_id, ip, status, note.strip()[:1000], analyst, now()))


def cases(path, scan_id):
    with closing(_db(path)) as db:
        rows = db.execute("SELECT ip, status, note, analyst, updated FROM cases WHERE scan_id = ?",
                          (scan_id,)).fetchall()
    return {r[0]: dict(zip(("status", "note", "analyst", "updated"), r[1:])) for r in rows}


# --- audit log ---
def log(path, user, action, detail=""):
    with closing(_db(path)) as db, db:
        db.execute("INSERT INTO audit (time, user, action, detail) VALUES (?, ?, ?, ?)",
                   (now(), user[:30], action, detail[:200]))


def audit_entries(path, limit=200):
    with closing(_db(path)) as db:
        rows = db.execute("SELECT time, user, action, detail FROM audit ORDER BY id DESC LIMIT ?",
                          (limit,)).fetchall()
    return [dict(zip(("time", "user", "action", "detail"), r)) for r in rows]


# --- detection settings ---
def get_settings(path):
    with closing(_db(path)) as db:
        saved = dict(db.execute("SELECT name, value FROM settings").fetchall())
    return {k: (saved.get(k, v) if k == "whitelist" else int(saved.get(k, v)))
            for k, v in DEFAULTS.items()}


def save_settings(path, form):
    """Validates everything before saving; raises ValueError with a readable message."""
    values = {}
    for name in DEFAULTS:
        if name == "whitelist":
            continue
        text = form.get(name, "")
        if not text.isdecimal() or not 1 <= int(text) <= 10000:
            raise ValueError("Each number must be between 1 and 10000.")
        values[name] = text
    ips = []
    for item in form.get("whitelist", "").replace(",", " ").split():
        try:
            ips.append(str(ipaddress.ip_address(item)))
        except ValueError:
            raise ValueError(f"Not a valid IP address: {item[:50]}")
    values["whitelist"] = " ".join(ips)
    with closing(_db(path)) as db, db:
        db.executemany("INSERT OR REPLACE INTO settings VALUES (?, ?)", values.items())


# --- login lockout ---
def is_locked(path, username):
    with closing(_db(path)) as db:
        row = db.execute("SELECT until FROM attempts WHERE username = ?", (username,)).fetchone()
    return bool(row) and row[0] > time.time()


def record_failure(path, username):
    with closing(_db(path)) as db, db:
        row = db.execute("SELECT count, until FROM attempts WHERE username = ?",
                         (username,)).fetchone()
        count, until = row or (0, 0)
        if until and until <= time.time():
            count, until = 0, 0
        count += 1
        if count >= MAX_ATTEMPTS:
            until = time.time() + LOCK_SECONDS
        db.execute("INSERT OR REPLACE INTO attempts VALUES (?, ?, ?)", (username, count, until))


def clear_failures(path, username):
    with closing(_db(path)) as db, db:
        db.execute("DELETE FROM attempts WHERE username = ?", (username,))
