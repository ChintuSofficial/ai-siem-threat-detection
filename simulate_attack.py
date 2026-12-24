"""Writes fake log lines into live/live.log so you can demo live monitoring.

It attacks nothing; it only writes text. Run it while the app is open.
"""
import random
import time
from datetime import datetime
from pathlib import Path

LOG = Path(__file__).parent / "live" / "live.log"


def ssh(ip, result, user):
    return f"{datetime.now():%b %d %H:%M:%S} server sshd[100]: {result} password for {user} from {ip} port 5022 ssh2"


def web(ip, path, status=200):
    return f'{ip} - - [{datetime.now():%d/%b/%Y:%H:%M:%S} +0530] "GET {path} HTTP/1.1" {status} 512'


def main():
    LOG.parent.mkdir(exist_ok=True)
    LOG.write_text("")
    normal = [lambda i=i: web(f"192.0.2.{i}", random.choice(["/", "/about", "/courses"]))
              for i in random.sample(range(1, 255), 15)]
    # New attacker addresses every run, from ranges reserved for examples.
    pool = [f"{net}.{host}" for net in ("198.51.100", "203.0.113") for host in range(1, 255)]
    brute, sqli, xss, traversal = random.sample(pool, 4)
    print(f"Attackers this run: {brute}, {sqli}, {xss}, {traversal}")

    # Each line is built when it is written, so it carries the current time.
    attack = [lambda: ssh(brute, "Failed", "root")] * random.randint(6, 12)
    attack += [lambda: ssh(brute, "Accepted", "admin"),
               lambda: web(sqli, "/item?id=1+UNION+SELECT+password", 500),
               lambda: web(xss, "/search?q=%3Cscript%3E"),
               lambda: web(traversal, "/get?file=../../etc/passwd", 403)]
    for number, item in enumerate(normal + attack, 1):
        line = item() if callable(item) else item
        with LOG.open("a") as handle:
            handle.write(line + "\n")
        print(f"{number}: {line}")
        time.sleep(random.uniform(0.5, 2))


if __name__ == "__main__":
    main()
