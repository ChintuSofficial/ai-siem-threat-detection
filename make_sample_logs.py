"""Creates fake SSH and web logs for testing. The IPs are documentation-only addresses."""
import csv
import random
from pathlib import Path

random.seed(7)
out = Path(__file__).parent / "sample_logs"
out.mkdir(exist_ok=True)

normal = [f"192.0.2.{i}" for i in range(10, 30)]
ssh, web = [], []


def stamp(i):
    return f"10:{i // 60 % 60:02d}:{i % 60:02d}"


def ssh_line(i, ip, result, user):
    return f"Dec 23 {stamp(i)} server sshd[{1000 + i}]: {result} password for {user} from {ip} port 5022 ssh2"


def web_line(i, ip, path, status):
    return f'{ip} - - [23/Dec/2026:{stamp(i)} +0530] "GET {path} HTTP/1.1" {status} 512'


i = 0
for ip in normal:
    for _ in range(random.randint(2, 6)):
        i += 1
        result = "Failed" if random.random() < 0.1 else "Accepted"
        ssh.append(ssh_line(i, ip, result, random.choice(["asha", "ravi", "meena"])))
        web.append(web_line(i, ip, random.choice(["/", "/login", "/courses", "/about"]), 200))

for n in range(40):
    ssh.append(ssh_line(i + n, "203.0.113.50", "Failed", random.choice(["root", "admin", "test", "oracle"])))
ssh.append(ssh_line(i + 41, "203.0.113.50", "Accepted", "admin"))

web.append(web_line(i + 1, "198.51.100.7", "/item?id=1%20UNION%20SELECT%20password%20FROM%20users", 500))
web.append(web_line(i + 2, "198.51.100.7", "/item?id=1'+OR+'1'='1", 200))
for n in range(25):
    web.append(web_line(i + 3 + n, "198.51.100.99", f"/hidden{n}", 404))

web.append(web_line(i + 30, "203.0.113.77", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", 200))
web.append(web_line(i + 31, "203.0.113.88", "/download?file=../../etc/passwd", 403))

(out / "ssh_sample.log").write_text("\n".join(ssh) + "\n")
(out / "web_sample.log").write_text("\n".join(web) + "\n")
print("Sample logs written to", out)


def windows_row(second, code, ip):
    text = (f"An account logon event.\n\nSubject:\n\tAccount Name:\t-\n\nAccount:\n\tAccount Name:\tadministrator\n"
            f"\nNetwork Information:\n\tSource Network Address:\t{ip}\n")
    return ["Audit Failure" if code == 4625 else "Audit Success", f"23-12-2026 10:00:{second:02d}",
            "Microsoft-Windows-Security-Auditing", code, "Logon", text]


with (out / "windows_sample.csv").open("w", newline="") as handle:
    writer = csv.writer(handle)
    writer.writerow(["Keywords", "Date and Time", "Source", "Event ID", "Task Category"])
    writer.writerows(windows_row(n, 4625, "203.0.113.60") for n in range(12))
    writer.writerow(windows_row(20, 4624, "203.0.113.60"))
    writer.writerow(windows_row(30, 4624, "192.0.2.15"))
