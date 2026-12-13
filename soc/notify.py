"""
Outbound notifications driven by Settings → Preferences → Alert Notifications.

Every sender is best-effort: a failing webhook or mail server is logged and
never breaks the caller (incident creation, scan completion).
"""
import logging
import threading

import requests
from django.conf import settings
from django.core.mail import send_mail

from soc import tenant_config

logger = logging.getLogger(__name__)


def _post(url, payload):
    try:
        requests.post(url, json=payload, timeout=10)
    except Exception as exc:
        logger.warning("Notification POST to %s failed: %s", url.split("?")[0], exc)


def _mail(subject, body, recipients):
    recipients = [r.strip() for r in recipients if r and r.strip()]
    if not recipients:
        return
    try:
        send_mail(subject, body, settings.DEFAULT_FROM_EMAIL, recipients, fail_silently=False)
    except Exception as exc:
        logger.warning("Notification email failed: %s", exc)


def _in_background(fn, *args):
    threading.Thread(target=fn, args=args, daemon=True).start()


def notify_incident(incident, background=True):
    """Send an incident to every configured channel whose severity filter matches."""
    if background:
        _in_background(notify_incident, incident, False)
        return
    prefs = tenant_config.get(incident.tenant, "prefs_config")
    if incident.severity not in (prefs.get("notify_severities") or []):
        return

    title = f"[{incident.severity.upper()}] {incident.title}"
    text = f"{title}\n\n{incident.description[:1500]}\n\nIncident #{incident.pk} · {incident.tenant}"

    if prefs.get("alert_email"):
        _mail(f"IntelData SOC: {title}", text, prefs["alert_email"].split(","))
    if prefs.get("slack_webhook"):
        _post(prefs["slack_webhook"], {"text": text})
    if prefs.get("webhook_url"):
        _post(prefs["webhook_url"], {
            "event": "incident.created", "id": incident.pk, "title": incident.title,
            "severity": incident.severity, "category": incident.category,
            "description": incident.description, "tenant": str(incident.tenant),
        })
    if prefs.get("pagerduty_key"):
        pd_sev = {"critical": "critical", "high": "error", "medium": "warning"}.get(incident.severity, "info")
        _post("https://events.pagerduty.com/v2/enqueue", {
            "routing_key": prefs["pagerduty_key"], "event_action": "trigger",
            "dedup_key": f"inteldata-incident-{incident.pk}",
            "payload": {"summary": title[:1024], "source": "IntelData SOC", "severity": pd_sev},
        })


def send_scan_digest(scan):
    """Email a short summary after each finished scan (Preferences → Vulnerability scan digest)."""
    prefs = tenant_config.get(scan.tenant, "prefs_config")
    if not prefs.get("vuln_digest") or not prefs.get("report_emails"):
        return
    findings = (scan.report or {}).get("findings", [])[:10]
    lines = [f"- [{f.get('severity', 'info')}] {f.get('name') or f.get('template_id') or ''}: "
             f"{(f.get('description') or '')[:150]}" for f in findings]
    body = (f"{scan.get_tool_display()} scan of {scan.target} finished: {scan.status}.\n"
            f"Critical {scan.critical} · High {scan.high} · Medium {scan.medium} · Low {scan.low} · "
            f"Total {scan.total}\n\n" + ("\n".join(lines) or "No findings."))
    _in_background(_mail, f"IntelData SOC scan digest: {scan.target}", body, prefs["report_emails"].split(","))


# ── Event notifications (sent by the background worker, see soc/alerting.py) ──

def send_event(tenant, *, title, text, severity, event, data=None, dedup_key=None):
    """Send one message to every channel the tenant configured. Returns the channels used.

    Unlike notify_incident this does not filter on severity: the caller decides
    whether the event is worth sending (soc/alerting.py applies the tenant's prefs).
    """
    prefs = tenant_config.get(tenant, "prefs_config")
    used = []
    if prefs.get("alert_email"):
        _mail(f"IntelData SOC: {title}", text, prefs["alert_email"].split(","))
        used.append("email")
    if prefs.get("slack_webhook"):
        _post(prefs["slack_webhook"], {"text": f"*{title}*\n{text}"})
        used.append("slack")
    if prefs.get("webhook_url"):
        _post(prefs["webhook_url"], {"event": event, "title": title, "severity": severity,
                                     "tenant": str(tenant), "text": text, "data": data or {}})
        used.append("webhook")
    if prefs.get("pagerduty_key") and severity in ("critical", "high"):
        _post("https://events.pagerduty.com/v2/enqueue", {
            "routing_key": prefs["pagerduty_key"], "event_action": "trigger",
            "dedup_key": dedup_key or f"inteldata-{event}-{tenant.pk}",
            "payload": {"summary": title[:1024], "source": "IntelData SOC",
                        "severity": "critical" if severity == "critical" else "error"},
        })
        used.append("pagerduty")
    if not used:
        logger.warning("No notification channel set for tenant %s (Settings → Preferences); not delivered: %s",
                       tenant, title)
    return used

