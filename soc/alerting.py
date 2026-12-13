"""
Notifications for things that happen while nobody is looking, run by the
background worker (manage.py run_worker) after each sync:

* new Wazuh alerts at the tenant's chosen severities,
* newly found vulnerabilities that are actively exploited (CISA KEV),
* monitored services going down or recovering.

Each run sends at most one digest per tenant and kind, so a burst of 50 alerts
is one message, not 50. What was already covered is stored on the rows
(``notified_at`` / ``notified_status``), so nothing is sent twice even if the
worker restarts.
"""
import logging
from datetime import timedelta

from django.conf import settings
from django.urls import reverse
from django.utils import timezone

from soc import notify, tenant_config

logger = logging.getLogger(__name__)

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
ALERT_WINDOW = timedelta(hours=2)    # older unsent alerts are marked, not sent (e.g. after downtime)
MAX_LINES = 10


def _link(name, query=""):
    base = (getattr(settings, "PUBLIC_BASE_URL", "") or "").rstrip("/")
    return f"{base}{reverse(name)}{query}" if base else ""


def _top(levels):
    for s in SEV_ORDER:
        if s in levels:
            return s
    return "info"


def _plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def notify_new_alerts(tenant, now=None):
    """One digest of new alerts at the tenant's notify severities. Returns the number covered."""
    from soc.models import SIEMAlert
    now = now or timezone.now()
    prefs = tenant_config.get(tenant, "prefs_config")
    pending = SIEMAlert.objects.filter(tenant=tenant, notified_at__isnull=True)
    if not prefs.get("notify_alerts", True):
        pending.update(notified_at=now)
        return 0
    severities = prefs.get("notify_severities") or []
    wanted = list(pending.filter(severity__in=severities, timestamp__gte=now - ALERT_WINDOW)
                  .order_by("-level", "-timestamp")[:500])
    ids = [a.pk for a in wanted]
    # Mark everything pending (including severities the tenant doesn't want) so it is not re-examined.
    pending.update(notified_at=now)
    if not wanted:
        return 0

    by_sev = {}
    for a in wanted:
        by_sev[a.severity] = by_sev.get(a.severity, 0) + 1
    top = _top(by_sev)
    agents = sorted({a.agent_name for a in wanted if a.agent_name})
    title = (f"[{top.upper()}] {_plural(len(wanted), 'new alert')}"
             + (f" on {agents[0]}" if len(agents) == 1 else f" on {len(agents)} endpoints" if agents else ""))
    lines = [f"- [{a.severity}] {a.rule_desc or 'Rule ' + a.rule_id} ({a.agent_name or 'unknown'}, "
             f"{timezone.localtime(a.timestamp):%H:%M})" for a in wanted[:MAX_LINES]]
    if len(wanted) > MAX_LINES:
        lines.append(f"... and {len(wanted) - MAX_LINES} more")
    summary = ", ".join(f"{n} {s}" for s, n in sorted(by_sev.items(), key=lambda kv: SEV_ORDER.index(kv[0])))
    link = _link("alerts", "?status=new&min_sev=low&range=24h")
    text = f"{summary}\n\n" + "\n".join(lines) + (f"\n\nReview: {link}" if link else "")
    notify.send_event(tenant, title=title, text=text, severity=top, event="alerts.new",
                      data={"count": len(wanted), "by_severity": by_sev, "alert_ids": ids[:100]},
                      dedup_key=f"inteldata-alerts-{tenant.pk}-{now:%Y%m%d%H%M}")
    return len(wanted)


def notify_exploited_vulns(tenant, now=None):
    """Digest of newly found vulnerabilities on the CISA Known Exploited list."""
    from soc.models import Vulnerability
    from soc.vuln_mgmt import kev_cves
    now = now or timezone.now()
    prefs = tenant_config.get(tenant, "prefs_config")
    pending = Vulnerability.objects.filter(tenant=tenant, notified_at__isnull=True)
    rows = list(pending.filter(status__in=Vulnerability.ACTIVE_STATUSES).exclude(cve="")
                .values("pk", "cve", "title", "severity", "target")[:5000])
    pending.update(notified_at=now)
    if not prefs.get("notify_kev", True) or not rows:
        return 0
    for r in rows:
        r["cves"] = [c.strip().upper() for c in r["cve"].split(",") if c.strip()]
    kev = kev_cves(c for r in rows for c in r["cves"])
    hits = [r for r in rows if kev.intersection(r["cves"])]
    if not hits:
        return 0
    targets = sorted({r["target"] for r in hits})
    title = (f"[CRITICAL] {_plural(len(hits), 'actively exploited vulnerability')}"
             .replace("vulnerabilitys", "vulnerabilities")
             + (f" on {targets[0]}" if len(targets) == 1 else f" on {len(targets)} assets"))
    lines = [f"- {', '.join(c for c in r['cves'] if c in kev)} ({r['severity']}) on {r['target']}: {r['title'][:90]}"
             for r in hits[:MAX_LINES]]
    if len(hits) > MAX_LINES:
        lines.append(f"... and {len(hits) - MAX_LINES} more")
    link = _link("vuln_management", "?kev=1")
    text = ("These CVEs are on CISA's Known Exploited Vulnerabilities list: attackers are using them now. "
            "Patch them first.\n\n" + "\n".join(lines) + (f"\n\nReview: {link}" if link else ""))
    notify.send_event(tenant, title=title, text=text, severity="critical", event="vulnerabilities.exploited",
                      data={"count": len(hits), "cves": sorted(kev)[:100]},
                      dedup_key=f"inteldata-kev-{tenant.pk}-{now:%Y%m%d%H%M}")
    return len(hits)


def notify_monitor_changes(tenant):
    """Tell the tenant when a monitored service goes down or comes back up."""
    from soc.models import MonitorCheck
    prefs = tenant_config.get(tenant, "prefs_config")
    down, recovered = [], []
    for c in MonitorCheck.objects.filter(tenant=tenant, status__in=["up", "down"]):
        if c.status == c.notified_status:
            continue
        if c.status == "down":
            down.append(c)
        elif c.notified_status == "down":
            recovered.append(c)
        MonitorCheck.objects.filter(pk=c.pk).update(notified_status=c.status)
    if not prefs.get("notify_monitor", True):
        return 0
    link = _link("monitoring")
    if down:
        names = ", ".join(c.name or c.target for c in down[:5])
        title = f"[HIGH] {_plural(len(down), 'service')} down: {names}"
        text = "\n".join(f"- {c.name or c.target} ({c.get_check_type_display()} {c.target})" for c in down)
        notify.send_event(tenant, title=title, text=text + (f"\n\nDetails: {link}" if link else ""),
                          severity="high", event="monitor.down",
                          data={"checks": [{"name": c.name, "target": c.target} for c in down]},
                          dedup_key=f"inteldata-monitor-{tenant.pk}")
    if recovered:
        names = ", ".join(c.name or c.target for c in recovered[:5])
        notify.send_event(tenant, title=f"[RESOLVED] {_plural(len(recovered), 'service')} back up: {names}",
                          text="\n".join(f"- {c.name or c.target} ({c.target})" for c in recovered),
                          severity="info", event="monitor.recovered",
                          data={"checks": [{"name": c.name, "target": c.target} for c in recovered]})
    return len(down) + len(recovered)
