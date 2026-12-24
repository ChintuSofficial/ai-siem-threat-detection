"""Turns raw log lines into simple event dictionaries."""
import csv
import io
import ipaddress
import re

# Linux SSH log: "Dec 23 10:00:01 server sshd[12]: Failed password for root from 1.2.3.4 port 22 ssh2"
SSH = re.compile(
    r"^(?P<time>\w{3}\s+\d+ [\d:]+).*sshd\[\d+\]: (?P<result>Failed|Accepted) password "
    r"for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")

# Apache/Nginx access log: 1.2.3.4 - - [23/Dec/2026:10:00:01 +0530] "GET /x HTTP/1.1" 200 512
WEB = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>.*?) HTTP/[\d.]+" '
    r'(?P<status>\d{3})')


def parse_line(line):
    m = SSH.search(line)
    if m:
        return {"type": "ssh", "ip": m["ip"], "time": m["time"], "user": m["user"],
                "failed": m["result"] == "Failed", "path": "", "status": 0}
    m = WEB.search(line)
    if m:
        status = int(m["status"])
        return {"type": "web", "ip": m["ip"], "time": m["time"], "user": "",
                "failed": status >= 400, "path": m["path"], "status": status}
    return None


ADDRESS = re.compile(r"Source Network Address:\s*(\S+)")
ACCOUNT = re.compile(r"Account Name:[ \t]*(\S+)")


def parse_windows(text):
    """Event Viewer "Save as CSV" export: logon events 4625 (failed) and 4624 (success)."""
    events, skipped = [], 0
    rows = csv.reader(io.StringIO(text))
    header = [h.strip() for h in next(rows, [])]
    try:
        when, event_id = header.index("Date and Time"), header.index("Event ID")
    except ValueError:
        return [], 0
    for row in rows:
        address = ADDRESS.search(row[-1]) if row else None
        try:
            code = row[event_id].strip()
            ip = str(ipaddress.ip_address(address.group(1)))
        except (IndexError, ValueError, AttributeError):
            skipped += 1
            continue
        if code not in ("4624", "4625") or ipaddress.ip_address(ip).is_loopback:
            skipped += 1
            continue
        accounts = ACCOUNT.findall(row[-1])
        user = accounts[-1] if accounts else ""
        result = "Failed" if code == "4625" else "Successful"
        events.append({"type": "windows", "ip": ip, "time": row[when].strip(), "user": user,
                       "failed": code == "4625", "path": "", "status": 0,
                       "raw": f"{row[when].strip()} EventID {code} {result} logon for {user} from {ip}"[:300]})
    return events, skipped


def parse_log(text):
    """Returns (events, number_of_lines_skipped)."""
    text = text.lstrip("\ufeff")
    if "Event ID" in text.split("\n", 1)[0]:
        return parse_windows(text)
    events, skipped = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        event = parse_line(line)
        if event:
            event["raw"] = line.strip()[:300]   # kept as evidence for the analyst
            events.append(event)
        else:
            skipped += 1
    return events, skipped
