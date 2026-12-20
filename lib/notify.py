"""Notifications for the watch service: syslog/audit log, webhook, e-mail.

Every channel is optional and failures never stop the watcher — they are logged.
  WATCH_WEBHOOK_URL   POST {"text": ..., "event": {...}} — works with Slack, Mattermost,
                      Rocket.Chat, Teams incoming-webhook connectors and generic receivers.
  SMTP_HOST / SMTP_PORT / SMTP_FROM / SMTP_TO / SMTP_STARTTLS / SMTP_USERNAME / SMTP_PASSWORD
                      e-mail via an internal relay (OT networks usually have one).
Syslog is covered by the audit log: every notification is also logged at INFO level,
which goes to LOG_FILE and SYSLOG_HOST when configured.
"""
from __future__ import annotations
import logging
import smtplib
import socket
from email.message import EmailMessage

from . import config
from .http_client import post_json, HTTPError
from .netutil import make_ssl_context

log = logging.getLogger("ot-quarantine")


def send(subject: str, body: str, event: dict | None = None) -> None:
    event = dict(event or {})
    flat = " ".join(f"{k}={v}" for k, v in event.items() if v not in (None, ""))
    log.info("NOTIFY: %s %s", subject, flat)
    _webhook(subject, body, event)
    _email(subject, body)


def _webhook(subject: str, body: str, event: dict) -> None:
    url = config.get("WATCH_WEBHOOK_URL")
    if not url:
        return
    try:
        post_json(url, {"text": f"{subject}\n{body}", "event": event}, timeout=10,
                  context=make_ssl_context(config.flag("TLS_VERIFY"), config.get("TLS_CA_FILE")))
    except HTTPError as exc:
        # Some receivers answer 200 with a non-JSON body ("ok") — that is a success.
        if exc.status == 0 and "invalid JSON" in str(exc.body):
            return
        log.warning("Webhook notification failed: %s", exc)


def _email(subject: str, body: str) -> None:
    host = config.get("SMTP_HOST")
    recipients = config.csv("SMTP_TO")
    if not host or not recipients:
        return
    msg = EmailMessage()
    msg["Subject"] = f"[ot-quarantine] {subject}"
    msg["From"] = config.get("SMTP_FROM") or f"ot-quarantine@{socket.gethostname()}"
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)
    try:
        with smtplib.SMTP(host, config.number("SMTP_PORT", 25), timeout=15) as smtp:
            if config.flag("SMTP_STARTTLS"):
                smtp.starttls(context=make_ssl_context(config.flag("TLS_VERIFY"), config.get("TLS_CA_FILE")))
            if config.get("SMTP_USERNAME"):
                smtp.login(config.get("SMTP_USERNAME"), config.get("SMTP_PASSWORD"))
            smtp.send_message(msg)
    except (OSError, smtplib.SMTPException) as exc:
        log.warning("E-mail notification failed: %s", exc)
