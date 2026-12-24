"""Containment: an analyst approves a block, and we prepare firewall rules for it.

Nothing is run automatically, so a false positive cannot lock out a real user.
"""
import ipaddress
from contextlib import closing
from datetime import datetime

from storage import connect

# Never block these: your own machine and local network.
PROTECTED = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def check_ip(text):
    """Returns a clean IP address, or raises ValueError. Log text is never trusted."""
    ip = ipaddress.ip_address(text)
    if "%" in text or ip.is_unspecified or any(ip in net for net in PROTECTED):
        raise ValueError("This address is protected and cannot be blocked.")
    return str(ip)


def _db(path):
    db = connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS blocked (ip TEXT PRIMARY KEY, created TEXT)")
    return db


def block(path, ip):
    ip = check_ip(ip)
    with closing(_db(path)) as db, db:
        db.execute("INSERT OR IGNORE INTO blocked VALUES (?, ?)",
                   (ip, datetime.now().strftime("%d %b %Y %H:%M")))


def unblock(path, ip):
    with closing(_db(path)) as db, db:
        db.execute("DELETE FROM blocked WHERE ip = ?", (ip,))


def blocked_ips(path):
    with closing(_db(path)) as db:
        return dict(db.execute("SELECT ip, created FROM blocked ORDER BY ip").fetchall())


def firewall_script(ips):
    lines = ["#!/bin/sh", "# Review before running on a Linux server you manage: sudo sh block_ips.sh"]
    for text in ips:
        ip = check_ip(text)
        tool = "ip6tables" if ":" in ip else "iptables"
        lines.append(f"{tool} -I INPUT -s {ip} -j DROP   # undo: {tool} -D INPUT -s {ip} -j DROP")
    return "\n".join(lines) + "\n"
