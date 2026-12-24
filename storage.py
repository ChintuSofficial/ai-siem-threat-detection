"""Saves every scan in SQLite so analysts can reopen it later."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime


def connect(path):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, filename TEXT, "
               "created TEXT, total INTEGER, skipped INTEGER, results TEXT)")
    return db


def save_scan(path, filename, total, skipped, results):
    with closing(connect(path)) as db, db:
        return db.execute(
            "INSERT INTO scans (filename, created, total, skipped, results) VALUES (?, ?, ?, ?, ?)",
            (filename, datetime.now().strftime("%d %b %Y %H:%M"), total, skipped,
             json.dumps(results))).lastrowid


def get_scan(path, scan_id):
    with closing(connect(path)) as db:
        row = db.execute("SELECT id, filename, created, total, skipped, results FROM scans WHERE id = ?",
                         (scan_id,)).fetchone()
    if not row:
        return None
    return dict(zip(("id", "filename", "created", "total", "skipped"), row[:5]),
                results=json.loads(row[5]))


def recent_scans(path, limit=10):
    with closing(connect(path)) as db:
        rows = db.execute("SELECT id, filename, created, total FROM scans ORDER BY id DESC LIMIT ?",
                          (limit,)).fetchall()
    return [dict(zip(("id", "filename", "created", "total"), r)) for r in rows]
