"""User accounts with two roles: admin and analyst. Passwords are stored only as salted hashes."""
import re
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

from storage import connect

USERNAME = re.compile(r"[a-z0-9._-]{3,30}")


def secret_key(path=".secret_key"):
    """Random key that signs the login cookie, created on first run."""
    file = Path(path)
    if not file.exists():
        file.write_text(secrets.token_hex(32))
    return file.read_text().strip()


def _db(path):
    db = connect(path)
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                   "username TEXT UNIQUE, password TEXT, role TEXT)")
        # Keep the admin password created by the previous version.
        if db.execute("SELECT 1 FROM sqlite_master WHERE name = 'admin'").fetchone():
            db.execute("INSERT OR IGNORE INTO users (username, password, role) "
                       "SELECT 'admin', password, 'admin' FROM admin")
            db.execute("DROP TABLE admin")
    return db


def has_users(path):
    with closing(_db(path)) as db:
        return db.execute("SELECT 1 FROM users").fetchone() is not None


def add_user(path, username, password, role="analyst"):
    """Raises ValueError with a message the page can show."""
    username = username.strip().lower()
    if not USERNAME.fullmatch(username):
        raise ValueError("Username needs 3 to 30 letters, digits, dots, dashes or underscores.")
    if len(password) < 8:
        raise ValueError("Use at least 8 characters for the password.")
    try:
        with closing(_db(path)) as db, db:
            db.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                       (username, generate_password_hash(password), role))
    except sqlite3.IntegrityError:
        raise ValueError("That username already exists.")


def check(path, username, password):
    """Returns the user's id if the password is right, otherwise None."""
    with closing(_db(path)) as db:
        row = db.execute("SELECT id, password FROM users WHERE username = ?",
                         (username.strip().lower(),)).fetchone()
    return row[0] if row and check_password_hash(row[1], password) else None


def get_user(path, user_id):
    with closing(_db(path)) as db:
        row = db.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,)).fetchone()
    return dict(zip(("id", "username", "role"), row)) if row else None


def list_users(path):
    with closing(_db(path)) as db:
        rows = db.execute("SELECT id, username, role FROM users ORDER BY id").fetchall()
    return [dict(zip(("id", "username", "role"), r)) for r in rows]


def delete_analyst(path, user_id):
    with closing(_db(path)) as db, db:
        db.execute("DELETE FROM users WHERE id = ? AND role = 'analyst'", (user_id,))
