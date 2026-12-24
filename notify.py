"""Optional Telegram and email messages for Critical alerts, configured in .env."""
import os
import smtplib
import threading
import urllib.parse
import urllib.request
from email.message import EmailMessage

_sent = set()


def send_telegram(text):
    token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if token and chat:
        data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
        urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", data, timeout=10)


def send_email(text):
    host, user = os.environ.get("SMTP_HOST"), os.environ.get("SMTP_USER")
    password, to = os.environ.get("SMTP_PASSWORD"), os.environ.get("ALERT_EMAIL_TO")
    if not (host and user and password and to):
        return
    message = EmailMessage()
    message["Subject"], message["From"], message["To"] = "SIEM AI: Critical alert", user, to
    message.set_content(text)
    with smtplib.SMTP_SSL(host, 465, timeout=10) as server:
        server.login(user, password)
        server.send_message(message)


def deliver(text):
    for send in (send_telegram, send_email):
        try:
            send(text)
        except Exception as problem:   # a failed message must never stop detection
            print(f"Notification failed: {type(problem).__name__}")


def configured():
    return bool(os.environ.get("TELEGRAM_BOT_TOKEN") or os.environ.get("SMTP_HOST"))


def critical_alerts(results):
    """Sends one message for Critical findings not already reported in this run."""
    if not configured():
        return
    lines = []
    for r in results:
        key = (r["ip"], tuple(a["name"] for a in r["alerts"]))
        if r["severity"] == "Critical" and key not in _sent:
            _sent.add(key)
            lines.append(f"{r['ip']} (risk {r['score']}): " + ", ".join(key[1]))
    if lines:
        text = "SIEM AI Critical alert\n" + "\n".join(lines[:10])
        threading.Thread(target=deliver, args=(text,), daemon=True).start()
