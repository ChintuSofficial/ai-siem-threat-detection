"""Checks detection against labelled cases, including ones designed to fool the rules."""
from detector import analyse
from parser import parse_log


def ssh(minute, result="Failed"):
    return f"Dec 23 10:{minute:02d}:00 host sshd[1]: {result} password for u from 203.0.113.5 port 22 ssh2"


def web(path, status=200):
    return f'203.0.113.5 - - [23/Dec/2026:10:00:00 +0530] "GET {path} HTTP/1.1" {status} 1'


# (description, is it really an attack?, log lines)
CASES = [
    ("fast brute force", True, [ssh(m // 3) for m in range(12)]),
    ("brute force then login", True, [ssh(0)] * 6 + [ssh(1, "Accepted")]),
    ("slow brute force, one try per 2 minutes", True, [ssh(m * 2) for m in range(20)]),
    ("very slow brute force, one try per 15 minutes", True,
     [f"Dec 23 {10 + n // 4:02d}:{n % 4 * 15:02d}:00 host sshd[1]: Failed password for u from 203.0.113.5 port 22 ssh2"
      for n in range(12)]),
    ("SQL union select", True, [web("/a?id=1+UNION+SELECT+1")]),
    ("SQL union hidden with comments", True, [web("/a?id=1/**/UNION/**/SELECT/**/1")]),
    ("SQL or 1=1", True, [web("/a?id=1'+OR+'1'='1")]),
    ("script tag", True, [web("/a?q=%3Cscript%3Ealert(1)%3C/script%3E")]),
    ("double-encoded script tag", True, [web("/a?q=%253Cscript%253E")]),
    ("path traversal", True, [web("/a?f=../../etc/passwd", 403)]),
    ("directory scan", True, [web(f"/x{i}", 404) for i in range(20)]),
    ("normal browsing", False, [web("/"), web("/about")]),
    ("one wrong password", False, [ssh(0), ssh(1, "Accepted")]),
    ("forgetful user, five wrong passwords", False, [ssh(m) for m in range(5)] + [ssh(5, "Accepted")]),
    ("search containing the word select", False, [web("/search?q=select+a+course")]),
    ("article about javascript", False, [web("/blog/learn-javascript")]),
    ("a few broken links", False, [web(f"/old{i}", 404) for i in range(3)]),
]


def evaluate():
    tally = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    wrong = []
    for name, attack, lines in CASES:
        flagged = any(r["alerts"] for r in analyse(parse_log("\n".join(lines))[0]))
        tally[("t" if flagged == attack else "f") + ("p" if flagged else "n")] += 1
        if flagged != attack:
            wrong.append(("Missed: " if attack else "False alarm: ") + name)
    return tally, wrong


if __name__ == "__main__":
    t, wrong = evaluate()
    print(f"Attacks caught : {t['tp']} of {t['tp'] + t['fn']}")
    print(f"False alarms   : {t['fp']} of {t['fp'] + t['tn']} normal cases")
    print(f"Precision      : {t['tp'] / (t['tp'] + t['fp']):.0%}")
    print(f"Recall         : {t['tp'] / (t['tp'] + t['fn']):.0%}")
    print("\n".join(wrong))
