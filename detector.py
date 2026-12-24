"""Rule-based detection plus Isolation Forest anomaly detection, per source IP."""
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from sklearn.ensemble import IsolationForest

from soc import DEFAULTS

SQLI = re.compile(r"(union\s+(all\s+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d+|;\s*drop\s+table|sleep\(\d+\))", re.I)
XSS = re.compile(r"(<script|javascript:|onerror\s*=)", re.I)
TRAVERSAL = re.compile(r"(\.\./|/etc/passwd)", re.I)


# attack name -> (MITRE ATT&CK technique ID, recommended action)
PLAYBOOK = {
    "SSH brute force": ("T1110", "Block the IP, use SSH keys and enable rate limiting (e.g. fail2ban)."),
    "Successful login from brute-force IP": ("T1078", "Treat as compromised: reset the password, end sessions, review activity."),
    "SQL injection attempt": ("T1190", "Use parameterised queries, check database logs, add a WAF rule."),
    "Cross-site scripting attempt": ("T1190", "Encode output, validate input, set a Content Security Policy."),
    "Directory traversal attempt": ("T1190", "Validate file paths and check which files were returned."),
    "Slow SSH brute force": ("T1110", "Block the IP, use SSH keys and watch this account over longer periods."),
    "Windows logon brute force": ("T1110", "Block the IP, set an account lockout policy and restrict RDP access."),
    "Slow Windows logon brute force": ("T1110", "Block the IP, set an account lockout policy and restrict RDP access."),
    "Web directory scanning": ("T1595.003", "Rate limit the IP and make sure no sensitive files are public."),
}


WINDOWS_FORMATS = ("%d-%m-%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p",
                   "%d-%m-%Y %I:%M:%S %p", "%d/%m/%Y %I:%M:%S %p", "%Y-%m-%d %H:%M:%S")


def parse_time(event):
    if event["type"] == "windows":   # the format depends on the computer's region setting
        for pattern in WINDOWS_FORMATS:
            try:
                return datetime.strptime(event["time"], pattern)
            except ValueError:
                pass
        return None
    try:
        if event["type"] == "ssh":   # SSH logs have no year, so a leap year is assumed
            return datetime.strptime("2000 " + event["time"], "%Y %b %d %H:%M:%S")
        return datetime.strptime(event["time"].split()[0], "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        return None


def burst(events, window, kind):
    """Largest number of failed logins of one kind inside any time window."""
    times = sorted(t for t in (parse_time(e) for e in events
                               if e["type"] == kind and e["failed"]) if t)
    best = start = 0
    for end, t in enumerate(times):
        while t - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def normalise(path):
    """Undoes common tricks: repeated URL encoding and SQL comments used as spaces."""
    for _ in range(3):
        path = unquote_plus(path)
    return re.sub(r"/\*.*?\*/", " ", path)


# attack name -> OWASP Top 10:2025 category (scanning is reconnaissance, so it has none)
OWASP = {
    "SSH brute force": "A07 Authentication Failures",
    "Successful login from brute-force IP": "A07 Authentication Failures",
    "SQL injection attempt": "A05 Injection",
    "Cross-site scripting attempt": "A05 Injection",
    "Directory traversal attempt": "A01 Broken Access Control",
}


def features(events):
    """The numbers the AI model looks at for one IP."""
    total = len(events)
    failed = sum(e["failed"] for e in events)
    return [total, failed, failed / total,
            len({e["user"] for e in events if e["user"]}),
            len({e["path"] for e in events if e["path"]})]


def rules(events, cfg):
    """Returns a list of (attack name, points, evidence)."""
    found = []
    for kind, label in (("ssh", "SSH"), ("windows", "Windows logon")):
        fast = burst(events, timedelta(minutes=cfg["window_minutes"]), kind)
        slow = burst(events, timedelta(minutes=cfg["slow_window_minutes"]), kind)
        if fast >= cfg["brute_threshold"]:
            found.append((f"{label} brute force", 60,
                          f"{fast} failed logins within {cfg['window_minutes']} minutes"))
        elif slow >= cfg["slow_threshold"]:
            found.append((f"Slow {label} brute force", 60,
                          f"{slow} failed logins within {cfg['slow_window_minutes']} minutes"))
        else:
            continue
        logins = [(parse_time(e), e["failed"]) for e in events if e["type"] == kind]
        first_fail = min(t for t, failed in logins if t and failed)
        if any(t and not failed and t > first_fail for t, failed in logins):
            found.append(("Successful login from brute-force IP", 30, "possible account takeover"))

    paths = [normalise(e["path"]) for e in events if e["type"] == "web"]
    for name, pattern, points in (("SQL injection attempt", SQLI, 70),
                                  ("Cross-site scripting attempt", XSS, 60),
                                  ("Directory traversal attempt", TRAVERSAL, 60)):
        hits = sum(1 for p in paths if pattern.search(p))
        if hits:
            found.append((name, points, f"{hits} matching request(s)"))

    not_found = len({e["path"] for e in events if e["status"] == 404})
    if not_found >= cfg["scan_threshold"]:
        found.append(("Web directory scanning", 50, f"{not_found} missing pages probed"))
    return found


def severity(score):
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def analyse(events, settings=None):
    cfg = {**DEFAULTS, **(settings or {})}
    trusted = set(cfg["whitelist"].split())
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event["ip"]].append(event)
    if not by_ip:
        return []

    ips = list(by_ip)
    unusual = {ip: False for ip in ips}
    # The model learns what "normal" looks like from the file, so it needs enough IPs.
    if len(ips) >= 10:
        model = IsolationForest(contamination=0.15, random_state=42)
        labels = model.fit_predict([features(by_ip[ip]) for ip in ips])
        unusual = {ip: bool(label == -1) for ip, label in zip(ips, labels)}

    results = []
    for ip in ips:
        found = [] if ip in trusted else rules(by_ip[ip], cfg)
        if ip in trusted:
            unusual[ip] = False
        score = max((points for _, points, _ in found), default=0)
        score += 10 * max(len(found) - 1, 0)          # several attack types
        score += 20 if unusual[ip] else 0             # AI says behaviour is unusual
        score = min(score, 100)
        minutes = Counter()
        if found:
            minutes.update(t.strftime("%m-%d %H:%M:%S")[:13] + "0" for t in map(parse_time, by_ip[ip]) if t)
        results.append({
            "minutes": dict(minutes),
            "ip": ip, "events": len(by_ip[ip]),
            "failed": sum(e["failed"] for e in by_ip[ip]),
            "score": score, "severity": severity(score), "unusual": unusual[ip],
            "samples": [e["raw"] for e in by_ip[ip][-12:]] if found or unusual[ip] else [],
            "alerts": [{"name": n, "evidence": ev, "mitre": PLAYBOOK[n][0], "action": PLAYBOOK[n][1],
                        "owasp": OWASP.get(n, "")}
                       for n, _, ev in found],
        })
    return sorted(results, key=lambda r: (-r["score"], r["ip"]))
