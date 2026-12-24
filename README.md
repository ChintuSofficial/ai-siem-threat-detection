# SIEM AI: Log Monitoring and Threat Detection

![Demo: live alerts, blocking an IP and the dashboard](docs/demo.gif)

## The problem
Servers record every login and web request, but attacks are buried among normal
lines. Small teams and college labs often have nobody reading those logs, and
commercial SIEM tools can be costly or complex to set up.

## Who it helps
Students learning SOC work, and small teams that want a quick first look at SSH
and web server logs.

## What it does
- Detects SSH brute force, account takeover, SQL injection, cross-site scripting,
  directory traversal and directory scanning
- Scores each source IP from 0 to 100, using rules plus Isolation Forest anomaly detection
- Live monitor, admin and SOC analyst logins, analyst-approved IP blocking
- Incident reports in PDF, JSON and CSV
- Case management (status, notes, analyst), audit log and login lockout
- Admin-editable detection rules and trusted IPs
- Slow brute force detection and Windows logon events (4625, 4624)
- Attack timeline, optional Telegram/email alerts and IP country lookup
- Alarm sound on the live monitor and optional webcam face login as a second step

![Dashboard](docs/dashboard.png)

## Architecture

```mermaid
flowchart LR
    A["SSH, web and Windows logs"] --> B[Parser]
    B --> C[Detection rules]
    B --> D[Isolation Forest]
    C --> E[Risk score and severity]
    D --> E
    E --> F[Dashboard and live monitor]
    F --> G[Analyst approves block]
    G --> H[Firewall script]
    F --> I[PDF, JSON, CSV reports]
    E --> J[(SQLite)]
```

## Detections and standards

| Detection | MITRE ATT&CK | OWASP Top 10:2025 |
|---|---|---|
| SSH brute force (5+ failures in 5 minutes) | T1110 | A07 Authentication Failures |
| Successful login after brute force | T1078 | A07 Authentication Failures |
| SQL injection | T1190 | A05 Injection |
| Cross-site scripting | T1190 | A05 Injection |
| Directory traversal | T1190 | A01 Broken Access Control |
| Slow brute force (10+ failures in 60 minutes) | T1110 | A07 Authentication Failures |
| Directory scanning (10+ missing pages) | T1595.003 | Not mapped |

## Quick start
Needs Python 3.10 or newer.

    pip install -r requirements.txt
    python app.py

Open http://127.0.0.1:5000 and create the `admin` account. The admin adds SOC
analysts under **Manage users**. For a live demo, open the live monitor and run
`python simulate_attack.py` in a second terminal. It only writes fake log lines.

## Secure coding
- No passwords or API keys in the application code
- Passwords stored as salted hashes; role checks on user management
- Secret key read from `.env` (see `.env.example`) or generated locally; both are git-ignored
- Parameterised SQL queries; log text is escaped in pages and neutralised in CSV
- IP addresses validated before going into firewall rules
- Cross-site form posts rejected; uploads limited to 5 MB

## Face login (optional second step)
    python setup_face_models.py

Then sign in, open **Face login**, enter your password and capture your face.
Later sign-ins ask for the password and then the face. Use `http://localhost:5000`
or `http://127.0.0.1:5000`, and allow camera access. If the camera fails, the
admin can reset an analyst's face under **Manage users**; for the admin, run
`python reset_face.py admin`.

It uses OpenCV's YuNet and SFace models. Only face templates are stored, not
photos. **There is no liveness check, so a photo or video may pass it.** That is
why it is used with the password and never instead of it. It has not been tested
for how often it rejects the right person or accepts a wrong one.

## Optional settings
Copy `.env.example` to `.env`.
- **Telegram or email:** fill in the values to get a message for new Critical alerts.
  Email uses SSL on port 465. Messages contain IPs and attack names.
- **IP country:** download `GeoLite2-Country.mmdb` with a free MaxMind account and
  set `GEOIP_DB`. Lookups happen on your computer.

## Windows logs
In Event Viewer, filter the Security log for event IDs 4624 and 4625, then save
the events as CSV and upload the file. `sample_logs/windows_sample.csv` is a
made-up example.

## Testing and accuracy
`python -m pytest` runs the automated tests. `python evaluate.py` runs 17
hand-written labelled cases (11 attacks, 6 normal): 10 of 11 attacks caught and
1 false alarm in 6. The rules were improved after seeing these cases, so this is
not a real-world accuracy figure. A public OpenSSH log from Loghub was also
parsed during development; it has no labels, so accuracy was not measured on it.

A Telegram test message was delivered. Not yet tested with real data: email
delivery, a real GeoLite2 database, a real Windows Event Viewer export and face
login with a real webcam.

## Known limitations
- A very slow brute force (for example one try every 15 minutes) is missed
- A user who mistypes a password five times quickly is flagged
- Windows date formats depend on region settings; only common ones are read
- Someone who knows a username can lock that account for 5 minutes
- A trusted IP is never alerted, even if it is later compromised
- Isolation Forest needs at least 10 IPs and always flags some as unusual
- Blocking generates a Linux firewall script; the app does not change the firewall
- No HTTPS, so run it only on your own computer
