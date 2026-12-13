from django.db import models as dj_models
from django.shortcuts import render, get_object_or_404, redirect
from django.http import HttpResponse, JsonResponse, Http404
from django.core.exceptions import PermissionDenied
import logging
from django.contrib.auth.decorators import login_required
from django.utils import timezone
from django.contrib import messages
from django.urls import reverse
from django.conf import settings as settings_mod
import csv
import json
import re

logger = logging.getLogger(__name__)

from accounts.models import TenantUser
from soc.models import (
    Incident, IncidentComment, BrandDomain, MonitorCheck, PatchStatus, BackupJob,
    TenantRiskScore, IOCWatchlist, ThreatFeedEntry, ContainerScan, AuditLog, VulnScan,
)
from subscriptions.utils import require_service, within_user_limit


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _get_membership(request):
    if getattr(request, "api_membership", None) is not None:
        return request.api_membership
    from accounts.membership import get_membership
    return get_membership(request)


def _tenant_or_403(request):
    m = _get_membership(request)
    if not m:
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied
    return m


def login_or_token(view):
    """Allow a session login, or ``Authorization: Token <tenant API token>``
    (Settings → Preferences → API Access) for read-only JSON endpoints."""
    import functools
    import hmac

    @functools.wraps(view)
    def wrapped(request, *args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Token ") and request.method == "GET":
            token = auth[6:].strip()
            from customers.models import TenantSettings
            ts = (TenantSettings.objects.filter(prefs_config__api_token=token)
                  .select_related("tenant").first()) if len(token) >= 32 else None
            if (ts and ts.tenant.is_approved
                    and hmac.compare_digest(ts.prefs_config.get("api_token", ""), token)):
                request.api_membership = TenantUser(tenant=ts.tenant, role="readonly")
                return view(request, *args, **kwargs)
            return JsonResponse({"error": "Invalid API token."}, status=401)
        if not request.user.is_authenticated:
            return JsonResponse({"error": "Authentication required."}, status=401)
        return view(request, *args, **kwargs)
    return wrapped


def _probe_monitor(check):
    """Actively probe a MonitorCheck's target and persist up/down + latency."""
    import socket, time
    target = (check.target or "").strip()
    status, ms = "unknown", None
    t0 = time.time()
    try:
        if check.check_type in ("http", "https") or target.startswith(("http://", "https://")):
            import requests
            url = target if target.startswith("http") else f"http://{target}"
            r = requests.get(url, timeout=8, allow_redirects=True,
                             headers={"User-Agent": "IntelData-Monitor/1.0"}, verify=False)
            ms = int((time.time() - t0) * 1000)
            status = "up" if r.status_code < 400 else ("degraded" if r.status_code < 500 else "down")
        else:
            # tcp / ping / dns → TCP connect (ICMP needs root)
            host = target.replace("https://", "").replace("http://", "").split("/")[0]
            port = 443 if "https" in target else 80
            if ":" in host:
                host, p = host.rsplit(":", 1)
                port = int(p) if p.isdigit() else port
            with socket.create_connection((host, port), timeout=8):
                ms = int((time.time() - t0) * 1000)
                status = "up"
    except Exception:
        status = "down"
    from django.utils import timezone as _tz
    check.status = status
    check.response_ms = ms
    check.last_check = _tz.now()
    check.save(update_fields=["status", "response_ms", "last_check"])
    return check


# ─────────────────────────────────────────────────────────────────────────────
# Dashboard (existing, enhanced with real counts)
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def dashboard(request):
    memberships = TenantUser.objects.filter(user=request.user).select_related("tenant")
    m = _get_membership(request)

    ctx = {"memberships": memberships, "membership": m, "primary": m, "auto_refresh": True}
    if m:
        ctx.update(_dashboard_data(m.tenant))
    return render(request, "soc/dashboard.html", ctx)


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _dashboard_data(tenant):
    """Everything the triage dashboard shows, plus a ranked "needs attention" list."""
    from datetime import timedelta
    from django.db.models import Count, Q
    from soc.models import SIEMAlert, Vulnerability
    from soc.vuln_mgmt import kev_cves

    now = timezone.now()
    d = {}
    attention = []   # (rank, level, title, detail, url)

    # ── Alerts (Wazuh, synced into SIEMAlert) ──────────────────────────────
    day = SIEMAlert.objects.filter(tenant=tenant, timestamp__gte=now - timedelta(hours=24))
    sev = dict(day.values_list("severity").annotate(n=Count("id")))
    d["alert_sev"] = [(s, sev.get(s, 0)) for s in ("critical", "high", "medium", "low")]
    d["alerts_day"] = sum(sev.values())
    d["alerts_new"] = SIEMAlert.badge_queryset(tenant).count()
    # hourly buckets for the last 24 h, split serious (critical/high) vs other
    buckets = [{"serious": 0, "other": 0} for _ in range(24)]
    for ts, sv in day.values_list("timestamp", "severity"):
        i = min(23, max(0, int((now - ts).total_seconds() // 3600)))
        buckets[23 - i]["serious" if sv in ("critical", "high") else "other"] += 1
    peak = max((b["serious"] + b["other"] for b in buckets), default=0) or 1
    for i, b in enumerate(buckets):
        b["h_serious"] = round(b["serious"] / peak * 100)
        b["h_other"] = round(b["other"] / peak * 100)
        b["label"] = (now - timedelta(hours=23 - i)).strftime("%H:00")
    d["alert_buckets"] = buckets
    d["recent_alerts"] = list(SIEMAlert.objects.filter(tenant=tenant)
                              .exclude(severity__in=["low", "info"]).order_by("-timestamp")[:6]) \
        or list(SIEMAlert.objects.filter(tenant=tenant).order_by("-timestamp")[:6])
    crit_new = SIEMAlert.badge_queryset(tenant).filter(severity__in=["critical", "high"]).count()
    if crit_new:
        attention.append((0, "critical", f"{crit_new} critical/high alert{'s'[:crit_new != 1]} not yet reviewed",
                          "New in the last 24 hours", reverse("alerts") + "?status=new&min_sev=high&range=24h"))
    elif d["alerts_new"]:
        attention.append((3, "medium", f"{d['alerts_new']} new alert{'s'[:d['alerts_new'] != 1]} to review",
                          "Medium severity and above, last 24 hours", reverse("alerts")))

    # ── Incidents ──────────────────────────────────────────────────────────
    active_inc = Incident.objects.filter(tenant=tenant, status__in=["open", "investigating", "contained"])
    d["open_incidents"] = active_inc.count()
    inc_sev = dict(active_inc.values_list("severity").annotate(n=Count("id")))
    d["inc_sev"] = [(s, inc_sev.get(s, 0)) for s in ("critical", "high", "medium", "low")]
    d["inc_summary"] = " · ".join(f"{n} {s}" for s, n in d["inc_sev"] if n)
    d["top_incidents"] = sorted(active_inc.select_related("assigned_to")[:50],
                                key=lambda i: (_SEV_RANK.get(i.severity, 9), -i.created_at.timestamp()))[:5]
    unassigned = active_inc.filter(assigned_to__isnull=True, severity__in=["critical", "high"]).count()
    crit_inc = inc_sev.get("critical", 0)
    if crit_inc:
        attention.append((0, "critical", f"{crit_inc} critical incident{'s'[:crit_inc != 1]} open",
                          "Priority P1", reverse("incidents") + "?status=open&severity=critical"))
    if unassigned:
        attention.append((1, "high", f"{unassigned} high-priority incident{'s'[:unassigned != 1]} unassigned",
                          "Assign an owner so they get worked", reverse("incidents") + "?assigned=none"))

    # ── Vulnerabilities ────────────────────────────────────────────────────
    vq = Vulnerability.objects.filter(tenant=tenant, status__in=Vulnerability.ACTIVE_STATUSES)
    v_sev = dict(vq.values_list("severity").annotate(n=Count("id")))
    d["vuln_sev"] = [(s, v_sev.get(s, 0)) for s in ("critical", "high", "medium", "low")]
    d["vulns_open"] = sum(v_sev.values())
    vrows = [[c.strip().upper() for c in cve.split(",") if c.strip()]
             for cve in vq.exclude(cve="").values_list("cve", flat=True)[:20000]]
    kev_set = kev_cves(c for cves in vrows for c in cves)
    kev = [cves for cves in vrows if kev_set.intersection(cves)]
    d["vulns_kev"] = len(kev)
    overdue = vq.filter(due_date__lt=now.date()).count()
    d["vulns_overdue"] = overdue
    d["top_assets"] = list(vq.values("target").annotate(
        crit=Count("id", filter=Q(severity="critical")),
        high=Count("id", filter=Q(severity="high")),
        total=Count("id")).order_by("-crit", "-high", "-total")[:5])
    if kev:
        attention.append((0, "critical", f"{len(kev)} vulnerabilit{'ies' if len(kev) != 1 else 'y'} actively exploited in the wild",
                          "On the CISA Known Exploited list — patch first", reverse("vuln_management") + "?kev=1"))
    if v_sev.get("critical"):
        attention.append((1, "high", f"{v_sev['critical']} critical vulnerabilit{'ies' if v_sev['critical'] != 1 else 'y'} open",
                          f"{overdue} past their due date" if overdue else "Across your endpoints and scans",
                          reverse("vuln_management") + "?severity=critical"))
    elif overdue:
        attention.append((2, "medium", f"{overdue} vulnerabilities past their due date", "SLA breached",
                          reverse("vuln_management") + "?overdue=1"))

    # ── Endpoints (Wazuh agents of this tenant) ────────────────────────────
    d["agents_total"] = d["agents_active"] = 0
    d["agents_down"] = []
    try:
        from intergration.wazuh.agents import get_agents
        for a in get_agents(tenant):
            d["agents_total"] += 1
            if a.get("status") == "active":
                d["agents_active"] += 1
            else:
                d["agents_down"].append(a)
    except Exception:
        pass
    if d["agents_down"]:
        n = len(d["agents_down"])
        attention.append((2, "medium", f"{n} endpoint agent{'s'[:n != 1]} not reporting",
                          ", ".join(a.get("name", "?") for a in d["agents_down"][:3]), reverse("wazuh-agents")))

    # ── Monitoring, backups, brand, patching ───────────────────────────────
    down = list(MonitorCheck.objects.filter(tenant=tenant, status="down").values_list("name", "target")[:5])
    d["monitor_down"] = MonitorCheck.objects.filter(tenant=tenant, status="down").count()
    d["monitor_total"] = MonitorCheck.objects.filter(tenant=tenant).count()
    if down:
        attention.append((1, "high", f"{d['monitor_down']} monitored service{'s'[:d['monitor_down'] != 1]} down",
                          ", ".join(n or t for n, t in down[:3]), reverse("monitoring")))
    d["backup_failed"] = BackupJob.objects.filter(tenant=tenant, status="failed").count()
    if d["backup_failed"]:
        attention.append((2, "medium", f"{d['backup_failed']} backup job{'s'[:d['backup_failed'] != 1]} failed",
                          "Restores may not be possible", reverse("backup_management")))
    d["brand_domains"] = BrandDomain.objects.filter(tenant=tenant, status__in=["new", "confirmed"]).count()
    brand_hi = BrandDomain.objects.filter(tenant=tenant, status="new", risk__in=["critical", "high"]).count()
    if brand_hi:
        attention.append((2, "medium", f"{brand_hi} high-risk look-alike domain{'s'[:brand_hi != 1]} to review",
                          "Possible phishing of your brand", reverse("brand_protection")))
    d["patch_missing"] = PatchStatus.objects.filter(tenant=tenant, status="missing").count()

    yesterday = now - timedelta(hours=24)
    d["ioc_hits"] = IOCWatchlist.objects.filter(tenant=tenant, hit_count__gt=0, last_hit__gte=yesterday).count()
    if d["ioc_hits"]:
        attention.append((0, "critical", f"{d['ioc_hits']} watched indicator{'s'[:d['ioc_hits'] != 1]} seen in the last 24 h",
                          "Your IOC watchlist matched live threat data", reverse("threat_intel") + "#watchlist"))

    d["team_members"] = TenantUser.objects.filter(tenant=tenant).select_related("user")[:8]
    try:
        d["risk"] = TenantRiskScore.compute(tenant)
    except Exception:
        d["risk"] = None
    attention.sort(key=lambda a: a[0])
    d["attention"] = [{"level": lv, "title": t, "detail": dt, "url": u} for _, lv, t, dt, u in attention]
    d["updated_at"] = now
    return d


# ─────────────────────────────────────────────────────────────────────────────
# Alerts
# ─────────────────────────────────────────────────────────────────────────────

_ALERT_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_ALERT_RANGES = {"1h": 1, "24h": 24, "7d": 24 * 7, "30d": 24 * 30, "all": None}


def _alerts_filtered(request, tenant):
    from datetime import timedelta
    from django.db.models import Q
    from soc.models import SIEMAlert
    g = request.GET
    defaults = not any(k in g for k in ("status", "min_sev", "range", "agent", "q"))
    status = g.get("status", "new")
    min_sev = g.get("min_sev", "medium")
    rng = g.get("range", "24h") if g.get("range", "24h") in _ALERT_RANGES else "24h"
    qs = SIEMAlert.objects.filter(tenant=tenant)
    if status == "new":
        qs = qs.filter(acknowledged=False)
    elif status == "acknowledged":
        qs = qs.filter(acknowledged=True)
    if min_sev in _ALERT_SEV_ORDER:
        qs = qs.filter(severity__in=_ALERT_SEV_ORDER[:_ALERT_SEV_ORDER.index(min_sev) + 1])
    if _ALERT_RANGES[rng]:
        qs = qs.filter(timestamp__gte=timezone.now() - timedelta(hours=_ALERT_RANGES[rng]))
    if g.get("agent"):
        qs = qs.filter(agent_name=g["agent"])
    q = (g.get("q") or "").strip()
    if q:
        cond = (Q(rule_desc__icontains=q) | Q(rule_id=q) | Q(full_log__icontains=q)
                | Q(agent_name__icontains=q))
        if _is_ip(q):
            cond |= Q(source_ip=q)
        qs = qs.filter(cond)
    return qs, {"status": status, "min_sev": min_sev, "range": rng, "defaults": defaults}


def _is_ip(v):
    import ipaddress
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


@login_required
def alerts_view(request):
    from datetime import timedelta
    from django.core.paginator import Paginator
    from django.db.models import Count
    from soc import permissions
    from soc.models import SIEMAlert
    from intergration.wazuh import indexer

    m = _tenant_or_403(request)
    tenant = m.tenant
    can_edit = permissions.can(request, m, "incidents")
    ip = request.META.get("REMOTE_ADDR")

    if request.method == "POST":
        action = request.POST.get("action", "")
        back = request.POST.get("next") or reverse("alerts")
        if not back.startswith("/"):
            back = reverse("alerts")
        if action == "sync":
            r = indexer.sync_tenant_alerts(tenant, force=True)
            if r["error"] == "not_configured":
                messages.error(request, "The Wazuh Indexer isn't connected yet (Settings → Integrations).")
            elif r["error"]:
                messages.error(request, f"Couldn't fetch alerts: {r['error']}")
            else:
                messages.success(request, f"Fetched {r['new']} new alert(s) from Wazuh.")
            return redirect(back)
        if not can_edit:
            messages.error(request, "Your role can view alerts but not change them.")
            return redirect(back)
        ids = [int(i) for i in request.POST.getlist("ids") if i.isdigit()][:2000]
        alerts = SIEMAlert.objects.filter(tenant=tenant, pk__in=ids)
        if not ids or not alerts.exists():
            messages.error(request, "Select at least one alert.")
            return redirect(back)
        if action in ("acknowledge", "reopen"):
            n = alerts.update(acknowledged=(action == "acknowledge"))
            AuditLog.objects.create(tenant=tenant, user=request.user, action="alert_update",
                                    detail=f"{'Acknowledged' if action == 'acknowledge' else 'Reopened'} {n} alert(s)",
                                    ip_address=ip)
            messages.success(request, f"{'Acknowledged' if action == 'acknowledge' else 'Reopened'} {n} alert(s).")
            return redirect(back)
        if action == "create_incident":
            rows = sorted(alerts[:200], key=lambda a: _ALERT_SEV_ORDER.index(a.severity)
                          if a.severity in _ALERT_SEV_ORDER else 9)
            top = rows[0]
            agents = sorted({a.agent_name for a in rows if a.agent_name})
            title = (f"Alert: {top.rule_desc} on {top.agent_name}" if len(rows) == 1
                     else f"{len(rows)} alerts on {', '.join(agents[:3]) or 'endpoints'}")
            lines = [f"- [{a.severity}] {a.timestamp:%Y-%m-%d %H:%M} {a.agent_name}: {a.rule_desc} "
                     f"(rule {a.rule_id}, level {a.level})" + (f" from {a.source_ip}" if a.source_ip else "")
                     for a in rows[:50]]
            inc = Incident.objects.create(
                tenant=tenant, title=title[:300],
                severity=top.severity if top.severity in dict(Incident.SEVERITY_CHOICES) else "medium",
                category="other", affected_host=(top.agent_name or "")[:255], source_ip=top.source_ip,
                assigned_to=request.user, detected_at=top.timestamp or timezone.now(),
                description="Raised from Alerts.\n\n" + "\n".join(lines))
            alerts.update(acknowledged=True)
            AuditLog.objects.create(tenant=tenant, user=request.user, action="incident_create",
                                    detail=f"#{inc.pk} from {len(rows)} alert(s)", ip_address=ip)
            try:
                from soc import notify
                notify.notify_incident(inc)
            except Exception:
                pass
            messages.success(request, f"Incident #{inc.pk} created; its alerts were acknowledged.")
            return redirect("incident_detail", pk=inc.pk)
        messages.error(request, "Unknown action.")
        return redirect(back)

    # ── GET ────────────────────────────────────────────────────────────────
    configured = indexer.is_configured()
    sync_error = None
    if configured:
        sync_error = indexer.sync_tenant_alerts(tenant).get("error")   # throttled to once a minute

    from soc import tenant_config
    prefs = tenant_config.get(tenant, "prefs_config")
    per_page = max(10, min(int(prefs.get("alerts_per_page") or 50), 200))
    qs, f = _alerts_filtered(request, tenant)
    page = Paginator(qs.order_by("-timestamp", "-pk"), per_page).get_page(request.GET.get("page"))

    day = SIEMAlert.objects.filter(tenant=tenant, timestamp__gte=timezone.now() - timedelta(hours=24))
    sev24 = dict(day.values_list("severity").annotate(n=Count("id")))
    stats = {
        "badge": SIEMAlert.badge_queryset(tenant).count(),
        "day_total": sum(sev24.values()),
        "crit_high": sev24.get("critical", 0) + sev24.get("high", 0),
        "agents": day.exclude(agent_name="").values("agent_name").distinct().count(),
        "unacked": SIEMAlert.objects.filter(tenant=tenant, acknowledged=False).count(),
        "total": SIEMAlert.objects.filter(tenant=tenant).count(),
    }
    top_rules = (day.values("rule_id", "rule_desc").annotate(n=Count("id")).order_by("-n")[:5])
    params = request.GET.copy()
    params.pop("page", None)
    is_platform = getattr(request.user, "is_platform_admin", False) or request.user.is_superuser

    return render(request, "soc/alerts.html", {
        "membership": m, "page": page, "f": f, "g": request.GET, "stats": stats, "top_rules": top_rules,
        "configured": configured, "sync_error": sync_error, "is_platform": is_platform,
        "can_edit": can_edit, "qs": params.urlencode(),
        "agents": sorted(set(SIEMAlert.objects.filter(tenant=tenant).exclude(agent_name="")
                             .values_list("agent_name", flat=True)))[:200],
        "severities": _ALERT_SEV_ORDER, "ranges": list(_ALERT_RANGES),
        "auto_refresh": True,
        "play_sound": prefs.get("sound_alerts") and any(a.severity == "critical" for a in page.object_list),
    })


@login_or_token
def api_alerts_json(request):
    m = _tenant_or_403(request)
    try:
        from intergration.wazuh.alerts import get_alerts
        limit  = int(request.GET.get("limit", 50))
        alerts = get_alerts(m.tenant, limit=limit)
    except Exception as e:
        alerts = []
    return JsonResponse({"alerts": alerts})


# ─────────────────────────────────────────────────────────────────────────────
# Incidents
# ─────────────────────────────────────────────────────────────────────────────

def _job_status():
    """Background worker health for Settings → System (platform admins)."""
    from datetime import timedelta
    from soc.models import JobRun
    from soc.management.commands.run_worker import JOBS
    rows = {r.name: r for r in JobRun.objects.all()}

    def every(s):
        return f"{s // 3600} h" if s >= 3600 else f"{s // 60} min"
    alerts = rows.get("alerts")
    ok = bool(alerts and alerts.last_end and alerts.last_end > timezone.now() - timedelta(minutes=5))
    return {"job_runs": [{"name": n, "every": every(v[0]), "row": rows.get(n) or JobRun(name=n)}
                         for n, v in JOBS.items()],
            "worker_ok": ok}


_INC_STATUS_GROUPS = {
    "open":        ["open"],
    "in_progress": ["investigating", "contained"],
    "resolved":    ["resolved", "false_positive"],
    "active":      ["open", "investigating", "contained"],
}


@login_required
def incidents_list(request):
    from django.core.paginator import Paginator
    from django.db.models import Count, Q, Case, When, IntegerField
    m = _tenant_or_403(request)
    g = request.GET

    base = Incident.objects.filter(tenant=m.tenant)
    by_status = dict(base.values_list("status").annotate(n=Count("id")))
    counts = {k: sum(by_status.get(s, 0) for s in v) for k, v in _INC_STATUS_GROUPS.items()}
    counts["all"] = sum(by_status.values())

    status = g.get("status", "active")
    qs = base.select_related("assigned_to")
    if status in _INC_STATUS_GROUPS:
        qs = qs.filter(status__in=_INC_STATUS_GROUPS[status])
    elif status in dict(Incident.STATUS_CHOICES):
        qs = qs.filter(status=status)
    else:
        status = "all"
    if g.get("severity") in dict(Incident.SEVERITY_CHOICES):
        qs = qs.filter(severity=g["severity"])
    if g.get("assigned") == "me":
        qs = qs.filter(assigned_to=request.user)
    elif g.get("assigned") == "none":
        qs = qs.filter(assigned_to__isnull=True)
    q = (g.get("q") or "").strip()
    if q:
        cond = Q(title__icontains=q) | Q(description__icontains=q) | Q(affected_host__icontains=q)
        if q.lstrip("#").isdigit():
            cond |= Q(pk=int(q.lstrip("#")))
        qs = qs.filter(cond)
    sort = g.get("sort", "priority")
    if sort == "newest":
        qs = qs.order_by("-created_at")
    elif sort == "oldest":
        qs = qs.order_by("created_at")
    else:
        sort = "priority"
        qs = qs.annotate(_rank=Case(*[When(severity=s, then=i) for i, s in
                                      enumerate(["critical", "high", "medium", "low", "info"])],
                                    default=9, output_field=IntegerField())).order_by("_rank", "-created_at")

    page = Paginator(qs, 25).get_page(g.get("page"))
    params = g.copy(); params.pop("page", None)
    return render(request, "soc/incidents.html", {
        "incidents":  page,
        "page":       page,
        "qs_no_page": params.urlencode(),
        "membership": m,
        "counts":     counts,
        "status":     status,
        "f":          {"severity": g.get("severity", ""), "assigned": g.get("assigned", ""), "q": q, "sort": sort},
        "severities": Incident.SEVERITY_CHOICES,
        "statuses":   Incident.STATUS_CHOICES,
        "filtered":   bool(q or g.get("severity") or g.get("assigned")),
    })


@login_required
def incident_detail(request, pk):
    from soc import permissions
    m = _tenant_or_403(request)
    incident = get_object_or_404(Incident, pk=pk, tenant=m.tenant)
    can_edit = permissions.can(request, m, "incidents")

    if request.method == "POST":
        if not can_edit:
            messages.error(request, "Your role cannot change incidents.")
            return redirect("incident_detail", pk=pk)
        action = request.POST.get("action")
        status_labels = dict(Incident.STATUS_CHOICES)
        events = []

        if action == "comment":
            body = request.POST.get("body", "").strip()
            if body:
                IncidentComment.objects.create(incident=incident, author=request.user, body=body[:10000])
                messages.success(request, "Note added.")
        elif action == "status":
            new_status = request.POST.get("status")
            if new_status in status_labels and new_status != incident.status:
                old = incident.status
                incident.status = new_status
                if new_status in ("resolved", "false_positive") and not incident.resolved_at:
                    incident.resolved_at = timezone.now()
                if new_status in ("open", "investigating", "contained"):
                    incident.resolved_at = None
                incident.save()
                events.append(f"Status changed from {status_labels.get(old, old)} to {status_labels[new_status]}")
                reason = request.POST.get("reason", "").strip()
                if reason:
                    events.append(f"Reason: {reason[:2000]}")
                # The SLA tracker records first acknowledgement when status leaves "open".
                try:
                    sla = incident.sla
                    if old == "open" and not sla.ack_at:
                        sla.ack_at = timezone.now()
                        sla.ack_met = bool(sla.ack_deadline and sla.ack_at <= sla.ack_deadline)
                        sla.save(update_fields=["ack_at", "ack_met"])
                    if new_status == "resolved" and sla.resolve_met is None and sla.resolve_deadline:
                        sla.resolve_met = incident.resolved_at <= sla.resolve_deadline
                        sla.save(update_fields=["resolve_met"])
                except Exception:
                    pass
        elif action == "assign":
            uid = request.POST.get("user_id")
            if not uid:
                if incident.assigned_to_id:
                    incident.assigned_to = None
                    incident.save(update_fields=["assigned_to", "updated_at"])
                    events.append("Unassigned")
            else:
                tu = TenantUser.objects.filter(tenant=m.tenant, user_id=uid).select_related("user").first()
                if tu and tu.user_id != incident.assigned_to_id:
                    incident.assigned_to = tu.user
                    incident.save(update_fields=["assigned_to", "updated_at"])
                    events.append(f"Assigned to {tu.user.get_full_name() or tu.user.username}")
        elif action == "details":
            changed = []
            sev = request.POST.get("severity")
            if sev in dict(Incident.SEVERITY_CHOICES) and sev != incident.severity:
                changed.append(f"severity {incident.severity} → {sev}")
                incident.severity = sev
            cat = request.POST.get("category")
            if cat in dict(Incident.CATEGORY_CHOICES) and cat != incident.category:
                changed.append(f"category → {dict(Incident.CATEGORY_CHOICES)[cat]}")
                incident.category = cat
            for field, label, limit in (("affected_host", "affected host", 255), ("mitre_tactic", "MITRE tactic", 100),
                                        ("mitre_technique", "MITRE technique", 100)):
                val = request.POST.get(field, "").strip()[:limit]
                if val != getattr(incident, field):
                    changed.append(f"{label} → {val or '(none)'}")
                    setattr(incident, field, val)
            ip = request.POST.get("source_ip", "").strip()
            if ip != (incident.source_ip or ""):
                import ipaddress
                try:
                    incident.source_ip = str(ipaddress.ip_address(ip)) if ip else None
                    changed.append(f"source IP → {ip or '(none)'}")
                except ValueError:
                    messages.error(request, f"{ip} is not a valid IP address.")
            if changed:
                incident.save()
                events.append("Updated " + ", ".join(changed))

        for e in events:
            IncidentComment.objects.create(incident=incident, author=request.user, body=f"[system] {e}")
        if events:
            AuditLog.objects.create(tenant=m.tenant, user=request.user,
                                    action="incident_close" if incident.status in ("resolved", "false_positive")
                                    and action == "status" else "incident_update",
                                    detail=f"#{incident.pk}: {'; '.join(events)}"[:1000],
                                    ip_address=request.META.get("REMOTE_ADDR"))
            messages.success(request, events[0] + ".")
        return redirect("incident_detail", pk=pk)

    # Threat-intel enrichment for the incident's indicators.
    intel = []
    try:
        from intergration.threat_intel import feeds
        values = [v for v in (incident.source_ip, incident.affected_host) if v]
        for value, entries in feeds.match_many(values).items():
            verdict, score, reasons = feeds.verdict(entries)
            intel.append({"value": value, "verdict": verdict, "score": score, "reasons": reasons[:6]})
    except Exception:
        pass

    comments = incident.comments.select_related("author")
    try:
        sla = incident.sla
    except Exception:
        sla = None
    return render(request, "soc/incident_detail.html", {
        "incident":   incident,
        "comments":   comments,
        "membership": m,
        "team":       TenantUser.objects.filter(tenant=m.tenant).select_related("user"),
        "statuses":   Incident.STATUS_CHOICES,
        "severities": Incident.SEVERITY_CHOICES,
        "categories": Incident.CATEGORY_CHOICES,
        "can_edit":   can_edit,
        "sla":        sla,
        "intel":      intel,
        "now":        timezone.now(),
    })


@login_required
def incident_create(request):
    m = _tenant_or_403(request)

    if request.method == "POST":
        inc = Incident.objects.create(
            tenant      = m.tenant,
            title       = request.POST.get("title", "").strip(),
            description = request.POST.get("description", "").strip(),
            severity    = request.POST.get("severity", "medium"),
            category    = request.POST.get("category", "other"),
            source_ip   = request.POST.get("source_ip") or None,
            affected_host = request.POST.get("affected_host", ""),
            mitre_tactic  = request.POST.get("mitre_tactic", ""),
            mitre_technique = request.POST.get("mitre_technique", ""),
            assigned_to = request.user,
            detected_at = timezone.now(),
        )
        messages.success(request, f"Incident #{inc.pk} created.")
        return redirect("incident_detail", pk=inc.pk)

    return render(request, "soc/incident_create.html", {
        "membership": m,
        "severities": Incident.SEVERITY_CHOICES,
        "categories": Incident.CATEGORY_CHOICES,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Brand Protection
# ─────────────────────────────────────────────────────────────────────────────

@login_required
@require_service("brand_protection", "Brand protection")
def brand_protection_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "scan":
            domain = request.POST.get("domain", "").strip()
            if domain:
                try:
                    from intergration.brand_protection.dnstwist_client import run_dnstwist, score_hit
                    result = run_dnstwist(domain, registered_only=False)
                    for hit in result.get("hits", []):
                        BrandDomain.objects.update_or_create(
                            tenant=tenant,
                            domain=hit.get("domain", ""),
                            defaults={
                                "fuzzer_type": hit.get("fuzzer", ""),
                                "dns_a":       ",".join(hit.get("dns_a", [])) if isinstance(hit.get("dns_a"), list) else hit.get("dns_a", ""),
                                "dns_mx":      ",".join(hit.get("dns_mx", [])) if isinstance(hit.get("dns_mx"), list) else hit.get("dns_mx", ""),
                                "country":     hit.get("geoip_country", ""),
                                "risk":        score_hit(hit),
                            }
                        )
                    messages.success(request, f"Scan complete — {len(result.get('hits', []))} domains found.")
                except Exception as e:
                    messages.error(request, f"Scan failed: {e}")

        elif action == "update_status":
            domain_id  = request.POST.get("domain_id")
            new_status = request.POST.get("status")
            try:
                bd = BrandDomain.objects.get(pk=domain_id, tenant=tenant)
                bd.status = new_status
                bd.save()
                messages.success(request, f"Status updated for {bd.domain}.")
            except BrandDomain.DoesNotExist:
                pass

        return redirect("brand_protection")

    # Handle GET check_domain quick-check
    check_domain = request.GET.get("check_domain", "")
    phishtank_result = None
    whois_result = None
    ct_results = None
    if check_domain:
        try:
            from intergration.brand_protection.phishtank_client import get_phishtank_client
            pt = get_phishtank_client()
            if pt:
                phishtank_result = pt.check_domain(check_domain)
        except Exception:
            pass
        try:
            from intergration.brand_protection.whois_client import whois_lookup
            whois_result = whois_lookup(check_domain)
        except Exception:
            pass
        try:
            from intergration.brand_protection.certstream_client import monitor_brand_certs
            ct_results = monitor_brand_certs(check_domain)
        except Exception:
            pass

    # Also check POST check_domain
    if request.method == "POST" and request.POST.get("action") == "check_domain":
        check_domain = request.POST.get("check_domain", "").strip()
        # redirect to GET so results are shareable
        from django.http import HttpResponseRedirect
        return HttpResponseRedirect(f"?check_domain={check_domain}")

    domains = BrandDomain.objects.filter(tenant=tenant)
    stats = {
        "critical": domains.filter(risk="critical").count(),
        "high":     domains.filter(risk="high").count(),
        "medium":   domains.filter(risk="medium").count(),
        "low":      domains.filter(risk="low").count(),
        "takedown_requested": domains.filter(status="takedown_requested").count(),
    }

    return render(request, "soc/brand_protection.html", {
        **_runner_context(request, m, PAGE_CATEGORIES["brand_protection"]),
        "bp_integrations": _integration_status("Brand Protection"),
        "runner_page":     "brand_protection",
        "domains":         domains,
        "stats":           stats,
        "membership":      m,
        "statuses":        BrandDomain.STATUS_CHOICES,
        "check_domain":    check_domain,
        "phishtank_result": phishtank_result,
        "whois_result":    whois_result,
        "ct_results":      ct_results,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Brand Protection Settings
# ─────────────────────────────────────────────────────────────────────────────

def _auto_scan_brand_domains(request, m, before, config):
    """Settings → Scan Management → 'Auto-scan new brand domains'."""
    from soc import tenant_config
    from soc.models import ScannerTool
    from soc.scan_runner import run_scan_async
    tenant = m.tenant
    if not tenant_config.get(tenant, "scan_config").get("bp_auto_scan"):
        return []
    tool = ScannerTool.resolve("dnstwist", tenant)
    if not tool or not tool.enabled or not tenant_config.tool_enabled_for(tenant, "dnstwist"):
        return []
    new = ({config.get("primary_domain", "")} | set(config.get("extra_domains", []))) - before
    started = []
    for domain in sorted(d for d in new if d)[:10]:
        scan = VulnScan.objects.create(tenant=tenant, tool=tool.key, target=domain,
                                       status="running", initiated_by=request.user)
        run_scan_async(scan.id, tool.key, domain, tenant_config.scan_options(tenant))
        started.append(domain)
    return started


@login_required
def brand_protection_settings_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        # Save brand identity & monitoring config to tenant settings
        # Store in a JSON setting on the tenant, or use a simple key-value store
        # For now store in a dedicated model or just pass back with success
        try:
            from customers.models import TenantSettings
            ts, _ = TenantSettings.objects.get_or_create(tenant=tenant)
            import json
            config = ts.brand_protection_config or {}
            before = {config.get("primary_domain", "")} | set(config.get("extra_domains", []))
            config = dict(config)

            # Brand identity
            config["brand_name"]     = request.POST.get("brand_name", "").strip()
            config["primary_domain"] = request.POST.get("primary_domain", "").strip()
            config["extra_domains"]  = [d.strip() for d in request.POST.get("extra_domains", "").splitlines() if d.strip()]
            config["keywords"]       = [k.strip() for k in request.POST.get("keywords", "").splitlines() if k.strip()]
            config["exec_names"]     = [e.strip() for e in request.POST.get("exec_names", "").splitlines() if e.strip()]

            # Domain monitoring toggles
            for flag in ["typosquatting", "homoglyph", "newly_registered", "ct_logs", "phishing_detection"]:
                config[flag] = request.POST.get(flag) == "on"
            config["tld_watchlist"] = request.POST.get("tld_watchlist", "").strip()

            # Dark web
            for flag in ["credential_leaks", "brand_mentions_dw", "data_for_sale", "code_leaks"]:
                config[flag] = request.POST.get(flag) == "on"
            config["email_domains"] = request.POST.get("email_domains", "").strip()

            # Social media
            for flag in ["sm_impersonation", "sm_scam_campaigns", "sm_trademark"]:
                config[flag] = request.POST.get(flag) == "on"
            config["social_platforms"] = request.POST.getlist("social_platforms")

            # App stores
            for flag in ["monitor_google_play", "monitor_app_store", "monitor_apk_sites"]:
                config[flag] = request.POST.get(flag) == "on"

            # Alerts
            config["alert_threshold"]  = request.POST.get("alert_threshold", "high")
            config["digest_frequency"] = request.POST.get("digest_frequency", "daily")
            config["notify_emails"]    = request.POST.get("notify_emails", "").strip()
            for flag in ["notify_email", "notify_slack", "notify_webhook"]:
                config[flag] = request.POST.get(flag) == "on"
            config["webhook_url"] = request.POST.get("webhook_url", "").strip()

            ts.brand_protection_config = config
            ts.save()
            messages.success(request, "Brand protection settings saved.")
            started = _auto_scan_brand_domains(request, m, before, config)
            if started:
                messages.info(request, f"Auto-scan started for {', '.join(started)} — "
                                       "results appear under Brand Protection → Run History.")
        except Exception as exc:
            messages.error(request, f"Could not save brand protection settings: {exc}")
        return redirect("brand_protection_settings")

    # GET — load existing config
    bp_config = {}
    try:
        from customers.models import TenantSettings
        ts = TenantSettings.objects.filter(tenant=tenant).first()
        if ts and hasattr(ts, "brand_protection_config") and ts.brand_protection_config:
            bp_config = ts.brand_protection_config
    except Exception:
        pass

    domains = BrandDomain.objects.filter(tenant=tenant)
    stats = {
        "total":    domains.count(),
        "critical": domains.filter(risk="critical").count(),
        "high":     domains.filter(risk="high").count(),
        "takedown": domains.filter(status="takedown_requested").count(),
    }

    return render(request, "soc/brand_protection_settings.html", {
        "membership": m,
        "bp_config":  bp_config,
        "domains":    domains,
        "stats":      stats,
        "social_platforms": ["X (Twitter)", "LinkedIn", "Facebook", "Instagram", "Telegram", "WhatsApp", "YouTube", "TikTok"],
    })


# ─────────────────────────────────────────────────────────────────────────────
# Monitoring
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def monitoring_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        action = request.POST.get("action")
        is_xhr = request.headers.get("X-Requested-With") == "XMLHttpRequest"
        if action == "add_check":
            chk = MonitorCheck.objects.create(
                tenant     = tenant,
                name       = request.POST.get("name", "").strip(),
                target     = request.POST.get("target", "").strip(),
                check_type = request.POST.get("check_type", "http"),
            )
            _probe_monitor(chk)  # probe immediately so status is real
            if is_xhr:
                return JsonResponse({"ok": True, "message": f"Monitor '{chk.name}' added ({chk.status})."})
            messages.success(request, "Monitor added.")
        elif action == "delete_check":
            MonitorCheck.objects.filter(pk=request.POST.get("check_id"), tenant=tenant).delete()
            if is_xhr:
                return JsonResponse({"ok": True, "message": "Monitor removed."})
            messages.success(request, "Monitor removed.")
        elif action == "refresh":
            for chk in MonitorCheck.objects.filter(tenant=tenant):
                _probe_monitor(chk)
            if is_xhr:
                return JsonResponse({"ok": True, "message": "All checks refreshed."})
            messages.success(request, "All checks refreshed.")
            return redirect("monitoring")
        elif action == "sync_uptime_kuma":
            try:
                from intergration.monitoring.uptime_kuma_client import get_uptime_kuma_client
                client = get_uptime_kuma_client()
                if client:
                    data = client.get_monitors()
                    for monitor in (data if isinstance(data, list) else []):
                        MonitorCheck.objects.update_or_create(
                            tenant=tenant,
                            name=monitor.get("name", ""),
                            defaults={
                                "target":    monitor.get("url", monitor.get("hostname", "")),
                                "check_type": "http" if monitor.get("type") == 1 else "ping",
                                "status":    "up" if monitor.get("active") else "down",
                            }
                        )
                    messages.success(request, "Synced from Uptime Kuma.")
                else:
                    messages.warning(request, "Uptime Kuma not configured.")
            except Exception as e:
                messages.error(request, f"Sync failed: {e}")
            if is_xhr:
                return JsonResponse({"ok": True, "message": "Uptime Kuma sync attempted."})
        if is_xhr:
            return JsonResponse({"ok": True, "message": "Done."})
        return redirect("monitoring")

    checks = MonitorCheck.objects.filter(tenant=tenant)
    up_count   = checks.filter(status="up").count()
    down_count = checks.filter(status="down").count()
    total_count = checks.count()

    # Build tool connection status list
    mon_tools = []
    prometheus_health = None
    netdata_health    = None
    zabbix_health     = None
    # Prometheus / Netdata / Zabbix are platform-wide (they watch IntelData's own
    # servers), so tenant users don't see their data.
    show_platform_tools = bool(getattr(request.user, "is_platform_admin", False) or request.user.is_superuser)

    try:
        from intergration.monitoring.prometheus_client import get_prometheus_client
        pc = get_prometheus_client() if show_platform_tools else None
        if pc:
            prometheus_health = pc.get_health_summary()
            mon_tools.append({"name": "Prometheus", "connected": True})
        else:
            mon_tools.append({"name": "Prometheus", "connected": False})
    except Exception:
        mon_tools.append({"name": "Prometheus", "connected": False})

    try:
        from intergration.monitoring.netdata_client import get_netdata_client
        nc = get_netdata_client() if show_platform_tools else None
        if nc:
            netdata_health = nc.get_health_summary()
            mon_tools.append({"name": "Netdata", "connected": True})
        else:
            mon_tools.append({"name": "Netdata", "connected": False})
    except Exception:
        mon_tools.append({"name": "Netdata", "connected": False})

    try:
        from intergration.monitoring.zabbix_client import get_zabbix_client
        zc = get_zabbix_client() if show_platform_tools else None
        if zc:
            zabbix_health = zc.get_health_summary()
            mon_tools.append({"name": "Zabbix", "connected": True})
        else:
            mon_tools.append({"name": "Zabbix", "connected": False})
    except Exception:
        mon_tools.append({"name": "Zabbix", "connected": False})

    # Wazuh agent data as "hosts"
    wazuh_agents = []
    wazuh_connected = False
    try:
        # Only this tenant's agents (its Wazuh group); never the whole manager.
        from intergration.wazuh.client import get_platform_wazuh_client
        from intergration.wazuh.agents import get_agents
        wc = get_platform_wazuh_client()
        if wc:
            agents = get_agents(tenant)
            for ag in agents:
                wazuh_agents.append({
                    "name":       ag.get("name", "—"),
                    "ip":         ag.get("ip", ""),
                    "status":     "up" if ag.get("status") == "active" else "down",
                    "os":         ag.get("os", {}).get("platform", "") if isinstance(ag.get("os"), dict) else "",
                    "last_check": ag.get("lastKeepAlive", ""),
                })
            wazuh_connected = True
            mon_tools.insert(0, {"name": "Wazuh", "connected": True})
        else:
            mon_tools.insert(0, {"name": "Wazuh", "connected": False})
    except Exception:
        mon_tools.insert(0, {"name": "Wazuh", "connected": False})

    if not show_platform_tools:
        mon_tools = [t for t in mon_tools if t["name"] == "Wazuh"]

    # Compute any_connected: external tools OR internal checks exist
    any_connected = any(t["connected"] for t in mon_tools) or total_count > 0

    # Build unified host list: wazuh agents + MonitorCheck records
    hosts = wazuh_agents
    if not hosts:
        hosts = [
            {
                "name":       c.name,
                "ip":         c.target,
                "status":     c.status,
                "os":         c.check_type,
                "last_check": c.last_check.strftime("%d %b %H:%M") if c.last_check else "—",
            }
            for c in checks
        ]

    hosts_up    = sum(1 for h in hosts if h.get("status") == "up")
    hosts_total = len(hosts)
    hosts_up_pct = round(hosts_up / hosts_total * 100) if hosts_total else 0

    # Uptime average from MonitorCheck records
    uptime_vals = [c.uptime_24h for c in checks if c.uptime_24h is not None]
    uptime_avg  = round(sum(uptime_vals) / len(uptime_vals), 1) if uptime_vals else None

    # Collect mon_alerts from external tools
    mon_alerts = []
    if zabbix_health and isinstance(zabbix_health, dict):
        for prob in zabbix_health.get("problems", []):
            mon_alerts.append({
                "host":     prob.get("hosts", [{}])[0].get("host", "—") if prob.get("hosts") else "—",
                "name":     prob.get("name", "—"),
                "severity": prob.get("severity", "info"),
                "priority": prob.get("priority", "0"),
            })
    if netdata_health and isinstance(netdata_health, dict):
        for alm in netdata_health.get("alarms", {}).values() if isinstance(netdata_health.get("alarms"), dict) else []:
            if alm.get("status") in ("CRITICAL", "WARNING"):
                mon_alerts.append({
                    "host":     alm.get("hostname", "—"),
                    "name":     alm.get("name", "—"),
                    "severity": "critical" if alm.get("status") == "CRITICAL" else "high",
                })

    return render(request, "soc/monitoring.html", {
        **_runner_context(request, m, PAGE_CATEGORIES["monitoring"]),
        "runner_page":       "monitoring",
        "checks":            checks,
        "up_count":          up_count,
        "down_count":        down_count,
        "total_count":       total_count,
        "membership":        m,
        "check_types":       MonitorCheck._meta.get_field("check_type").choices,
        "prometheus_health": prometheus_health,
        "netdata_health":    netdata_health,
        "zabbix_health":     zabbix_health,
        "mon_tools":         mon_tools,
        "any_connected":     any_connected,
        "hosts":             hosts,
        "hosts_up":          hosts_up,
        "hosts_total":       hosts_total,
        "hosts_up_pct":      hosts_up_pct,
        "mon_alerts_count":  len(mon_alerts),
        "mon_alerts":        mon_alerts,
        "services_count":    total_count,
        "uptime_avg":        uptime_avg,
        "wazuh_connected":   wazuh_connected,
        "wazuh_agents":      wazuh_agents,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Patch Management
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def patch_management_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST" and request.POST.get("action") == "sync":
        try:
            from intergration.wazuh.agents import get_agents
            from intergration.wazuh.client import get_platform_wazuh_client
            client = get_platform_wazuh_client()
            if client is None:
                messages.warning(request, "Wazuh isn't connected. Connect a Wazuh manager in Settings → Integrations to pull patch/CVE data from your endpoints.")
                return redirect("patch_management")
            agents = [a for a in get_agents(tenant) if str(a.get("id")) != "000"]
            # Wazuh 4.8+ keeps Vulnerability Detector results in the Wazuh Indexer.
            from intergration.wazuh import indexer
            try:
                vcounts = indexer.vulnerability_counts([a.get("id") for a in agents])
            except indexer.IndexerError:
                vcounts = {}
            if not indexer.is_configured():
                messages.warning(request, "Connect the Wazuh Indexer (Settings → Integrations) to get CVE counts per host.")
            for agent in agents:
                agent_id = agent.get("id")
                total_vulns = vcounts.get(str(agent_id).zfill(3), {}).get("total", 0)
                PatchStatus.objects.update_or_create(
                    tenant=tenant,
                    agent_id=agent_id,
                    defaults={
                        "hostname":    agent.get("name", ""),
                        "os_platform": agent.get("os", {}).get("platform", ""),
                        "os_version":  agent.get("os", {}).get("version", ""),
                        "cve_count":   total_vulns,
                        "status":      "missing" if total_vulns > 0 else "patched",
                        "last_sync":   timezone.now(),
                    }
                )
            messages.success(request, "Patch status synced from Wazuh.")
        except Exception as e:
            messages.error(request, f"Sync failed: {e}")
        return redirect("patch_management")

    patches = PatchStatus.objects.filter(tenant=tenant)
    from django.db.models import Sum
    stats = {
        "patched":  patches.filter(status="patched").count(),
        "missing":  patches.filter(status="missing").count(),
        "pending":  patches.filter(status="pending").count(),
        "unknown":  patches.filter(status="unknown").count(),
    }
    from intergration.wazuh.client import is_wazuh_configured
    return render(request, "soc/patch_management.html", {
        "patches":    patches,
        "stats":      stats,
        "membership": m,
        "wazuh_configured": is_wazuh_configured(),
        # stat-card keys the template reads
        "critical_patches": patches.filter(status="missing").count(),
        "important_patches": patches.filter(status="pending").count(),
        "pending_count":    patches.filter(status="pending").count(),
        "applied_count":    patches.filter(status="patched").count(),
        "total_cves":       patches.aggregate(n=Sum("cve_count"))["n"] or 0,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Backup Management
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def backup_management_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "add_job":
            BackupJob.objects.create(
                tenant      = tenant,
                name        = request.POST.get("name", "").strip(),
                target      = request.POST.get("target", "").strip(),
                destination = request.POST.get("destination", "").strip(),
            )
            messages.success(request, "Backup job added.")
        elif action == "delete_job":
            BackupJob.objects.filter(pk=request.POST.get("job_id"), tenant=tenant).delete()
        elif action == "mark_verified":
            BackupJob.objects.filter(pk=request.POST.get("job_id"), tenant=tenant).update(verified=True)
            messages.success(request, "Backup marked as verified.")
        return redirect("backup_management")

    jobs = BackupJob.objects.filter(tenant=tenant)
    stats = {
        "success": jobs.filter(status="success").count(),
        "failed":  jobs.filter(status="failed").count(),
        "pending": jobs.filter(status="pending").count(),
        "verified": jobs.filter(verified=True).count(),
    }
    return render(request, "soc/backup_management.html", {
        "jobs":       jobs,
        "stats":      stats,
        "membership": m,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Threat Intelligence
# ─────────────────────────────────────────────────────────────────────────────

_TI_CATEGORY = {"openphish": "phishing", "cisa_kev": "vuln", "feodo": "malware", "threatfox": "malware",
                "urlhaus": "malware", "malwarebazaar": "malware", "blocklistde": "intrusion",
                "emergingthreats": "intrusion", "spamhaus": "intrusion"}


def _ti_premium_status():
    from intergration.models import PlatformIntegrationCredential
    names = [("VirusTotal", "virustotal"), ("AbuseIPDB", "abuseipdb"), ("GreyNoise", "greynoise"),
             ("Shodan", "shodan"), ("AlienVault OTX", "otx"), ("URLScan.io", "urlscan"), ("MISP", "misp"),
             ("OpenCTI", "opencti")]
    connected = set(PlatformIntegrationCredential.objects.filter(
        integration__integration_type__in=[k for _, k in names]).values_list("integration__integration_type", flat=True))
    return [{"name": n, "key": k, "connected": k in connected} for n, k in names]


def _ti_feed_status():
    from intergration.threat_intel import feeds
    from soc.models import ThreatFeedStatus
    st = {x.feed: x for x in ThreatFeedStatus.objects.all()}
    out = []
    for key, (name, _f, _snap, needs_key, about) in feeds.FEEDS.items():
        x = st.get(key)
        out.append({"key": key, "name": name, "about": about, "needs_key": needs_key,
                    "status": x.status if x else "never", "total": x.total if x else 0,
                    "added": x.added if x else 0, "error": x.error if x else "",
                    "last_sync": x.last_sync if x else None, "last_success": x.last_success if x else None,
                    "duration": x.duration_s if x else 0})
    return out


@login_required
def threat_intel_view(request):
    from datetime import timedelta
    from collections import Counter
    from django.db.models import Count
    from django.db.models.functions import TruncDate
    from intergration.threat_intel import feeds, correlate, lookup as ti_lookup
    from soc import permissions
    from soc.models import ThreatDismissal

    m = _tenant_or_403(request)
    tenant = m.tenant
    can_edit = permissions.can(request, m, "incidents")
    now = timezone.now()

    if request.method == "POST":
        action = request.POST.get("action", "")
        ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest"
        if action == "sync":
            started = feeds.sync_in_background()
            msg = "Syncing all feeds — progress shows live below." if started else "A sync is already running."
            if ajax:
                return JsonResponse({"ok": started, "message": msg})
            messages.info(request, msg)
            return redirect("threat_intel")
        if not can_edit:
            messages.error(request, "Your role can view threat intel but not change it.")
            return redirect("threat_intel")
        if action == "add_watchlist":
            t, v = feeds.classify(request.POST.get("value", ""))
            ioc_type = request.POST.get("ioc_type") or t
            if not v or ioc_type not in dict(IOCWatchlist.TYPE_CHOICES):
                messages.error(request, "Enter a valid IP, domain, URL, hash, email or CVE.")
            else:
                obj, created = IOCWatchlist.objects.get_or_create(
                    tenant=tenant, ioc_type=ioc_type, value=v,
                    defaults={"severity": request.POST.get("severity", "high") if request.POST.get("severity") in dict(Incident.SEVERITY_CHOICES) else "high",
                              "description": request.POST.get("description", "")[:500],
                              "source": request.POST.get("source", "manual")[:100], "added_by": request.user})
                AuditLog.objects.create(tenant=tenant, user=request.user, action="ioc_watchlist",
                                        detail=f"{ioc_type}:{v}", ip_address=request.META.get("REMOTE_ADDR"))
                messages.success(request, f"{'Added' if created else 'Already watching'} {v}.")
        elif action == "import_watchlist":
            added = skipped = 0
            sev = request.POST.get("severity") if request.POST.get("severity") in dict(Incident.SEVERITY_CHOICES) else "high"
            text = request.POST.get("values", "")
            upload = request.FILES.get("file")
            if upload and upload.size < 2_000_000:
                text += "\n" + upload.read().decode("utf-8", "ignore")
            for raw in list(dict.fromkeys(text.replace(",", "\n").splitlines()))[:5000]:
                t, v = feeds.classify(raw)
                if t not in dict(IOCWatchlist.TYPE_CHOICES):
                    skipped += 1 if raw.strip() else 0
                    continue
                _o, created = IOCWatchlist.objects.get_or_create(
                    tenant=tenant, ioc_type=t, value=v,
                    defaults={"severity": sev, "source": "import", "added_by": request.user,
                              "description": request.POST.get("description", "")[:500]})
                added += created
            AuditLog.objects.create(tenant=tenant, user=request.user, action="ioc_watchlist",
                                    detail=f"Imported {added} indicators", ip_address=request.META.get("REMOTE_ADDR"))
            messages.success(request, f"Imported {added} new indicator(s)" + (f", skipped {skipped} unrecognised line(s)." if skipped else "."))
        elif action in ("remove_watchlist", "toggle_watchlist"):
            w = IOCWatchlist.objects.filter(tenant=tenant, pk=request.POST.get("wl_id")).first()
            if w and action == "remove_watchlist":
                w.delete()
            elif w:
                w.active = not w.active
                w.save(update_fields=["active"])
        elif action == "create_incident":
            ind = request.POST.get("indicator", "").strip()
            match = next((r for r in correlate.environment_matches(tenant) if r["indicator"] == ind), None)
            if not match:
                messages.error(request, "That match is no longer present.")
            else:
                t = match["type"]
                feed_key = next((k for k, (n, *_r) in feeds.FEEDS.items() if n in match["feeds"]), "")
                inc = Incident.objects.create(
                    tenant=tenant, severity=match["severity"] if match["severity"] in dict(Incident.SEVERITY_CHOICES) else "high",
                    category=_TI_CATEGORY.get(feed_key, "other"),
                    title=f"Threat intel match: {ind} ({match['threat'] or match['verdict']})"[:300],
                    description="Raised from Threat Intelligence.\n\n"
                                f"Indicator: {ind} ({t})\nVerdict: {match['verdict']} ({match['score']}/100)\n"
                                f"Feeds: {', '.join(match['feeds'])}\nThreat: {match['threat']}\n\n"
                                "Seen in your environment:\n- " + "\n- ".join(match["where"]),
                    source_ip=ind if t == "ip" else None,
                    affected_host=ind if t in ("domain", "url") else "",
                    detected_at=now)
                AuditLog.objects.create(tenant=tenant, user=request.user, action="incident_create",
                                        detail=f"#{inc.pk} from threat intel match {ind}",
                                        ip_address=request.META.get("REMOTE_ADDR"))
                try:
                    from soc import notify
                    notify.notify_incident(inc)
                except Exception:
                    pass
                messages.success(request, f"Incident #{inc.pk} created.")
                return redirect("incident_detail", pk=inc.pk)
        elif action == "dismiss_threat":
            from datetime import timedelta
            from soc.models import ThreatDismissal
            ind = request.POST.get("indicator", "").strip()[:512]
            reason = request.POST.get("reason")
            if not ind or reason not in dict(ThreatDismissal.REASON_CHOICES):
                messages.error(request, "Choose a reason to dismiss this threat.")
            else:
                days = request.POST.get("days", "")
                until = now + timedelta(days=int(days)) if days.isdigit() and int(days) > 0 else None
                ThreatDismissal.objects.update_or_create(
                    tenant=tenant, indicator=ind,
                    defaults={"reason": reason, "note": request.POST.get("note", "")[:500], "until": until,
                              "dismissed_by": request.user})
                label = dict(ThreatDismissal.REASON_CHOICES)[reason]
                AuditLog.objects.create(tenant=tenant, user=request.user, action="threat_dismiss",
                                        detail=f"Dismissed {ind} — {label}" + (f" until {until:%Y-%m-%d}" if until else ""),
                                        ip_address=request.META.get("REMOTE_ADDR"))
                messages.success(request, f"{ind} dismissed ({label}" + (f", until {until:%d %b %Y}" if until else "") + ").")
            return redirect(reverse("threat_intel") + "#matches")
        elif action == "restore_threat":
            from soc.models import ThreatDismissal
            d = ThreatDismissal.objects.filter(tenant=tenant, pk=request.POST.get("id")).first()
            if d:
                AuditLog.objects.create(tenant=tenant, user=request.user, action="threat_dismiss",
                                        detail=f"Restored {d.indicator}", ip_address=request.META.get("REMOTE_ADDR"))
                messages.success(request, f"{d.indicator} is back in the list.")
                d.delete()
            return redirect(reverse("threat_intel") + "#matches")
        elif action == "bulk_lookup":
            request.session["ti_bulk"] = request.POST.get("values", "")[:20000]
            return redirect(reverse("threat_intel") + "?bulk=1#lookup")
        return redirect(reverse("threat_intel") + ("#watchlist" if "watchlist" in action else ""))

    # Keep feeds fresh: start a background sync when they are over an hour old.
    syncing = False
    if feeds.is_stale():
        syncing = feeds.sync_in_background(only_stale=True)

    from soc.models import ThreatFeedEntry
    entries = ThreatFeedEntry.objects.all()
    total = entries.count()
    by_type = dict(entries.values_list("ioc_type").annotate(n=Count("id")).values_list("ioc_type", "n"))
    by_feed = {feeds.feed_name(k): n for k, n in entries.values_list("feed").annotate(n=Count("id")).values_list("feed", "n")}
    new_24h = entries.filter(first_seen__gte=now - timedelta(hours=24)).count()
    top_threats = list(entries.exclude(feed__in=["cisa_kev", "tor"]).exclude(threat="")
                       .values("threat").annotate(n=Count("id")).order_by("-n")[:8])
    daily = {d: n for d, n in entries.filter(first_seen__gte=now - timedelta(days=13))
             .annotate(d=TruncDate("first_seen")).values_list("d").annotate(n=Count("id")).values_list("d", "n")}
    days = [(now - timedelta(days=i)).date() for i in range(13, -1, -1)]
    trend = [{"day": d, "n": daily.get(d, 0)} for d in days]
    trend_max = max([t["n"] for t in trend] + [1])

    kev_all = sorted(entries.filter(feed="cisa_kev").values("value", "threat", "context", "severity"),
                     key=lambda e: e["context"].get("date_added") or "", reverse=True)
    cutoff = (now - timedelta(days=30)).strftime("%Y-%m-%d")
    kev_30 = [k for k in kev_all if (k["context"].get("date_added") or "") >= cutoff]

    matches, dismissed = correlate.split_dismissed(tenant, correlate.environment_matches(tenant))
    env_cves = {r["indicator"] for r in matches if r["type"] == "cve"}

    watchlist = list(IOCWatchlist.objects.filter(tenant=tenant).select_related("added_by").order_by("-active", "-hit_count", "-created_at")[:500])
    in_feeds = feeds.match_many([w.value for w in watchlist])
    for w in watchlist:
        w.feed_hits = sorted({feeds.feed_name(e.feed) for e in in_feeds.get(w.value, [])})

    result = None
    q = request.GET.get("q", "").strip()
    if q:
        result = ti_lookup.investigate(tenant, q, request.GET.get("type", "auto"))
        AuditLog.objects.create(tenant=tenant, user=request.user, action="ioc_search",
                                detail=f"{result.get('type') or '?'}:{q}"[:500], ip_address=request.META.get("REMOTE_ADDR"))
    bulk_rows = None
    if request.GET.get("bulk") and request.session.get("ti_bulk"):
        bulk_rows = ti_lookup.bulk(tenant, request.session["ti_bulk"])

    feed_status = _ti_feed_status()
    return render(request, "soc/threat_intel.html", {
        "membership": m, "can_edit": can_edit,
        "stats": {"total": total, "new_24h": new_24h, "matches": len(matches),
                  "malicious_matches": sum(1 for r in matches if r["verdict"] == "malicious"),
                  "watchlist": len([w for w in watchlist if w.active]),
                  "watch_hits": sum(1 for w in watchlist if w.hit_count),
                  "kev_30": len(kev_30), "kev_ransomware": sum(1 for k in kev_all if k["context"].get("ransomware")),
                  "kev_total": len(kev_all), "env_cves": len(env_cves),
                  "feeds_ok": sum(1 for f in feed_status if f["status"] == "ok"), "feeds_total": len(feed_status)},
        "by_type": sorted(by_type.items(), key=lambda x: -x[1]), "by_feed": sorted(by_feed.items(), key=lambda x: -x[1]),
        "type_max": max(list(by_type.values()) + [1]), "feed_max": max(list(by_feed.values()) + [1]),
        "top_threats": top_threats, "threat_max": max([t["n"] for t in top_threats] + [1]),
        "trend": trend, "trend_max": trend_max,
        "kev": kev_30[:20] or kev_all[:20], "env_cves": env_cves,
        "matches": matches[:200], "dismissed": dismissed,
        "dismiss_reasons": ThreatDismissal.REASON_CHOICES,
        "watchlist": watchlist,
        "feed_status": feed_status,
        "premium": _ti_premium_status(),
        "result": result, "q": q, "qtype": request.GET.get("type", "auto"),
        "bulk_rows": bulk_rows, "bulk_text": request.session.get("ti_bulk", "") if request.GET.get("bulk") else "",
        "feed_choices": [(k, v[0]) for k, v in feeds.FEEDS.items()],
        "ioc_types": IOCWatchlist.TYPE_CHOICES, "severities": Incident.SEVERITY_CHOICES,
        "syncing": syncing, "abusech_missing": not getattr(settings_mod, "ABUSECH_AUTH_KEY", ""),
    })


@login_required
def api_ti_feed(request):
    """Latest feed indicators for the live activity stream. ?type=&feed=&q=&after=<id>&limit="""
    from intergration.threat_intel import feeds
    from soc.models import ThreatFeedEntry
    from django.utils.timesince import timesince
    _tenant_or_403(request)
    qs = ThreatFeedEntry.objects.all()
    if request.GET.get("type"):
        qs = qs.filter(ioc_type=request.GET["type"])
    if request.GET.get("feed"):
        qs = qs.filter(feed=request.GET["feed"])
    else:
        qs = qs.exclude(feed__in=["cisa_kev"])
    if request.GET.get("q"):
        from django.db.models import Q
        qq = request.GET["q"][:100]
        qs = qs.filter(Q(value__icontains=qq) | Q(threat__icontains=qq))
    after = request.GET.get("after", "")
    newer = qs.filter(id__gt=int(after)).count() if after.isdigit() else 0
    try:
        limit = max(10, min(int(request.GET.get("limit", 50)), 500))
    except ValueError:
        limit = 50
    rows = [{"id": e.id, "value": e.value, "type": e.ioc_type, "feed": feeds.feed_name(e.feed), "feed_key": e.feed,
             "threat": e.threat, "severity": e.severity, "confidence": e.confidence,
             "ago": timesince(e.first_seen).split(",")[0] + " ago", "first_seen": e.first_seen.isoformat()}
            for e in qs.order_by("-first_seen", "-id")[:limit]]
    return JsonResponse({"rows": rows, "newer": newer, "total": qs.count()})


@login_required
def api_ti_status(request):
    """Feed sync status for the live progress panel."""
    from soc.models import ThreatFeedEntry
    from django.utils.timesince import timesince
    _tenant_or_403(request)
    rows = _ti_feed_status()
    for r in rows:
        r["last_sync"] = (timesince(r["last_sync"]).split(",")[0] + " ago") if r["last_sync"] else "never"
        r.pop("last_success", None)
    return JsonResponse({"feeds": rows, "running": any(r["status"] == "running" for r in rows),
                         "total": ThreatFeedEntry.objects.count()})


@login_required
def ti_blocklist(request, ioc_type):
    """Plain-text blocklist for firewalls / proxies / DNS filters. ?feeds=feodo,spamhaus&min_confidence=70"""
    from intergration.threat_intel import feeds
    m = _tenant_or_403(request)
    if ioc_type not in ("ip", "domain", "url", "hash"):
        raise Http404
    chosen = [f for f in request.GET.get("feeds", "").split(",") if f in feeds.FEEDS]
    try:
        min_conf = int(request.GET.get("min_confidence", 0))
    except ValueError:
        min_conf = 0
    AuditLog.objects.create(tenant=m.tenant, user=request.user, action="report_export",
                            detail=f"Threat intel blocklist ({ioc_type})", ip_address=request.META.get("REMOTE_ADDR"))
    resp = HttpResponse(feeds.blocklist_text(ioc_type, chosen, min_conf), content_type="text/plain; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="intelData-blocklist-{ioc_type}.txt"'
    return resp


@login_required
def ti_watchlist_csv(request):
    m = _tenant_or_403(request)
    resp = HttpResponse(content_type="text/csv; charset=utf-8")
    resp["Content-Disposition"] = 'attachment; filename="intelData-ioc-watchlist.csv"'
    w = csv.writer(resp)
    w.writerow(["Type", "Value", "Severity", "Active", "Source", "Hits (30d)", "Last hit", "Description", "Added", "Added by"])
    for i in IOCWatchlist.objects.filter(tenant=m.tenant).select_related("added_by"):
        w.writerow([i.ioc_type, i.value, i.severity, "yes" if i.active else "no", i.source, i.hit_count,
                    i.last_hit or "", i.description, i.created_at, i.added_by.username if i.added_by else ""])
    return resp


# ─────────────────────────────────────────────────────────────────────────────
# Risk Score (AJAX / page)
# ─────────────────────────────────────────────────────────────────────────────

@login_or_token
def risk_score_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant
    score = TenantRiskScore.compute(tenant)
    if request.headers.get("Accept") == "application/json":
        return JsonResponse({
            "score": score.score, "grade": score.grade,
            "incident_pts": score.incident_pts, "monitor_pts": score.monitor_pts,
            "patch_pts": score.patch_pts, "brand_pts": score.brand_pts,
        })
    return JsonResponse({"score": score.score, "grade": score.grade})


# ─────────────────────────────────────────────────────────────────────────────
# Container Scanning (Trivy)
# ─────────────────────────────────────────────────────────────────────────────

@login_required
@require_service("vuln_scanning", "Container scanning")
def container_scan_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    if request.method == "POST":
        image = request.POST.get("image", "").strip()
        if image:
            scan = ContainerScan.objects.create(tenant=tenant, image=image, status="running")

            # Trivy image scans (DB download + analysis) can take a while, so
            # run in a background thread and let the page poll for the result.
            import threading

            def _worker(scan_id, img):
                from django.db import connection
                from intergration.vulnerability.trivy_client import scan_image, parse_trivy_report
                try:
                    parsed = parse_trivy_report(scan_image(img))
                    counts = parsed.get("counts", {})
                    ContainerScan.objects.filter(pk=scan_id).update(
                        status="done" if "error" not in parsed else "failed",
                        critical=counts.get("critical", 0), high=counts.get("high", 0),
                        medium=counts.get("medium", 0), low=counts.get("low", 0),
                        total=parsed.get("total", 0), report=parsed,
                        error_msg=parsed.get("error", ""),
                    )
                except Exception as exc:
                    ContainerScan.objects.filter(pk=scan_id).update(status="failed", error_msg=str(exc)[:1000])
                finally:
                    connection.close()

            threading.Thread(target=_worker, args=(scan.id, image), daemon=True).start()
            messages.info(request, f"Scanning image {image}… results will appear shortly.")
        return redirect("container_scans")

    scans = ContainerScan.objects.filter(tenant=tenant)
    return render(request, "soc/container_scans.html", {"scans": scans, "membership": m})


# ─────────────────────────────────────────────────────────────────────────────
# Audit Log
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def audit_log_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant
    action_filter = request.GET.get("action", "")
    qs = AuditLog.objects.filter(tenant=tenant).select_related("user")
    if action_filter:
        qs = qs.filter(action=action_filter)
    logs = qs[:200]

    all_logs = AuditLog.objects.filter(tenant=tenant)
    ioc_count = all_logs.filter(action__in=["ioc_search", "ioc_watchlist"]).count()
    incident_count = all_logs.filter(action__in=["incident_create", "incident_update", "incident_close"]).count()
    login_count = all_logs.filter(action="user_login").count()
    export_count = all_logs.filter(action="report_export").count()

    return render(request, "soc/audit_log.html", {
        "logs": logs,
        "membership": m,
        "ioc_count": ioc_count,
        "incident_count": incident_count,
        "login_count": login_count,
        "export_count": export_count,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Reporting
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def reports_view(request):
    """Report builder: pick a report, filters and format; history and schedules."""
    from soc import reports as R, permissions
    from soc.models import GeneratedReport, ScheduledReport, ScannerTool
    m = _tenant_or_403(request)
    tenant = m.tenant
    can_schedule = permissions.can(request, m, "settings")

    if request.method == "POST":
        action = request.POST.get("action", "")
        if not can_schedule:
            messages.error(request, "Your role cannot manage report schedules.")
        elif action == "schedule_add":
            key = request.POST.get("report_key", "")
            recipients = request.POST.get("recipients", "").strip()
            from django.core.validators import validate_email
            from django.core.exceptions import ValidationError
            emails = [e.strip() for e in recipients.replace(";", ",").split(",") if e.strip()]
            try:
                for e in emails:
                    validate_email(e)
                ok = key in R.REPORTS and emails and len(emails) <= 20
            except ValidationError:
                ok = False
            if not ok:
                messages.error(request, "Choose a report and enter valid email addresses (up to 20).")
            else:
                sched = ScheduledReport(
                    tenant=tenant, report_key=key, created_by=request.user,
                    params=R.Params(request.POST).to_dict(),
                    fmt=request.POST.get("fmt") if request.POST.get("fmt") in dict(ScheduledReport.FORMAT_CHOICES) else "pdf",
                    frequency=request.POST.get("frequency") if request.POST.get("frequency") in dict(ScheduledReport.FREQ_CHOICES) else "weekly",
                    recipients=", ".join(emails))
                sched.next_run = sched.compute_next_run()
                sched.save()
                AuditLog.objects.create(tenant=tenant, user=request.user, action="report_schedule",
                                        detail=f"{R.REPORTS[key][0]} {sched.frequency} to {sched.recipients}",
                                        ip_address=request.META.get("REMOTE_ADDR"))
                messages.success(request, f"Scheduled. First email: {timezone.localtime(sched.next_run):%d %b %Y %H:%M}.")
        elif action in ("schedule_toggle", "schedule_delete", "schedule_send"):
            sched = ScheduledReport.objects.filter(tenant=tenant, pk=request.POST.get("id")).first()
            if sched and action == "schedule_toggle":
                sched.enabled = not sched.enabled
                sched.next_run = sched.compute_next_run()
                sched.save(update_fields=["enabled", "next_run"])
            elif sched and action == "schedule_delete":
                sched.delete()
                messages.success(request, "Schedule removed.")
            elif sched and action == "schedule_send":
                from soc.management.commands.send_scheduled_reports import send_one
                err = send_one(sched, advance=False)
                (messages.error if err else messages.success)(request, err or f"Sent to {sched.recipients}.")
        elif action == "history_delete":
            GeneratedReport.objects.filter(tenant=tenant, pk=request.POST.get("id")).delete()
        return redirect("reports")

    catalog = [{"key": k, "title": t, "description": d, "filters": f,
                "statuses": R.STATUS_OPTIONS.get(k, [])}
               for k, (t, d, _b, f, perm) in R.REPORTS.items() if permissions.can(request, m, perm)]
    history = GeneratedReport.objects.filter(tenant=tenant).select_related("created_by").defer("snapshot")[:50]
    month_start = timezone.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return render(request, "soc/reports.html", {
        "membership": m,
        "catalog": catalog,
        "formats": R.FORMATS,
        "periods": R.PERIODS,
        "severities": R.SEVERITIES,
        "tools": [(t.key, t.name) for t in ScannerTool.for_tenant(tenant)],
        "history": history,
        "schedules": ScheduledReport.objects.filter(tenant=tenant),
        "freq_choices": ScheduledReport.FREQ_CHOICES,
        "sched_formats": ScheduledReport.FORMAT_CHOICES,
        "can_schedule": can_schedule,
        "total_reports": GeneratedReport.objects.filter(tenant=tenant).count(),
        "this_month_count": GeneratedReport.objects.filter(tenant=tenant, created_at__gte=month_start).count(),
        "scheduled_count": ScheduledReport.objects.filter(tenant=tenant, enabled=True).count(),
    })


def _report_response(report, fmt, history_id=None, request=None):
    from soc import reports as R
    if fmt == "html":
        return render(request, "soc/report_view.html", {"report": report, "history_id": history_id,
                                                        "formats": R.FORMATS})
    body, ctype, fname = R.render(report, fmt)
    resp = HttpResponse(body, content_type=ctype)
    resp["Content-Disposition"] = f'attachment; filename="{fname}"'
    return resp


@login_required
def report_generate(request):
    """GET ?report=<key>&fmt=<html|pdf|xlsx|csv|json>&<filters>: build, save to history, return."""
    from soc import reports as R, permissions
    from soc.models import GeneratedReport
    m = _tenant_or_403(request)
    key = request.GET.get("report", "")
    fmt = request.GET.get("fmt", "html")
    if key not in R.REPORTS or fmt not in R.FORMATS:
        messages.error(request, "Unknown report or format.")
        return redirect("reports")
    if not permissions.can(request, m, R.REPORTS[key][4]):
        raise PermissionDenied
    params = R.Params(request.GET)
    try:
        report = R.build(key, m.tenant, params, request)
    except Exception as exc:
        logger.exception("Report %s failed", key)
        messages.error(request, f"Could not build the report: {exc}")
        return redirect("reports")
    saved = GeneratedReport.objects.create(
        tenant=m.tenant, report_key=key, title=report["title"], params=params.to_dict(),
        snapshot=report, row_count=report["row_count"], created_by=request.user)
    AuditLog.objects.create(tenant=m.tenant, user=request.user, action="report_export",
                            detail=f"{report['title']} ({fmt}, {report['period']})",
                            ip_address=request.META.get("REMOTE_ADDR"))
    return _report_response(report, fmt, saved.pk, request)


@login_required
def report_download(request, pk, fmt):
    """Download a saved report in any format, exactly as it was generated."""
    from soc import reports as R, permissions
    from soc.models import GeneratedReport
    m = _tenant_or_403(request)
    saved = get_object_or_404(GeneratedReport, pk=pk, tenant=m.tenant)
    if fmt not in R.FORMATS:
        raise Http404
    if saved.report_key in R.REPORTS and not permissions.can(request, m, R.REPORTS[saved.report_key][4]):
        raise PermissionDenied
    return _report_response(saved.snapshot, fmt, saved.pk, request)


@login_required
def api_scans_export(request):
    """Download selected tool runs: ?ids=1,2,3&fmt=csv|xlsx|json|pdf|txt (txt = raw tool output)."""
    from soc import reports as R
    m = _tenant_or_403(request)
    fmt = request.GET.get("fmt", "csv")
    params = R.Params({"ids": request.GET.get("ids", ""), "period": "0",
                       "include_raw": "1" if fmt in ("txt", "json") else ""})
    if not params.ids:
        return HttpResponse("Select at least one run.", status=400, content_type="text/plain")
    scans = list(VulnScan.objects.filter(tenant=m.tenant, pk__in=params.ids).values_list("pk", flat=True))
    if not scans:
        raise Http404
    AuditLog.objects.create(tenant=m.tenant, user=request.user, action="report_export",
                            detail=f"Scan data for run(s) {', '.join(map(str, scans[:20]))} as {fmt}",
                            ip_address=request.META.get("REMOTE_ADDR"))
    if fmt == "txt":
        names = R._tool_names(m.tenant)
        parts = []
        for s in VulnScan.objects.filter(tenant=m.tenant, pk__in=scans).order_by("pk"):
            rep = s.report if isinstance(s.report, dict) else {}
            parts.append("\n".join([
                "=" * 78,
                f"Run #{s.pk} · {names.get(s.tool, s.tool)} · {s.target} · {s.status} · {R._dt(s.created_at)}",
                f"Command: {s.command or rep.get('command', '')}",
                "=" * 78,
                rep.get("raw_output") or rep.get("raw") or "(no output)",
                ("\n--- stderr ---\n" + rep["raw_stderr"]) if rep.get("raw_stderr") else "",
                ("\n--- error ---\n" + s.error_msg) if s.error_msg else "",
            ]))
        resp = HttpResponse("\n\n".join(parts), content_type="text/plain; charset=utf-8")
        resp["Content-Disposition"] = f'attachment; filename="intelData-scan-output-{timezone.now():%Y-%m-%d}.txt"'
        return resp
    if fmt not in R.RENDERERS:
        return HttpResponse("Unknown format.", status=400, content_type="text/plain")
    report = R.build("scans", m.tenant, params, request)
    report["title"] = "Scan results"
    return _report_response(report, fmt, None, request)


@login_required
def export_incidents_csv(request):
    m = _tenant_or_403(request)
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="incidents.csv"'
    writer = csv.writer(response)
    writer.writerow(["ID", "Title", "Severity", "Status", "Category", "Source IP",
                     "Affected Host", "MITRE Tactic", "MITRE Technique",
                     "Assigned To", "Detected At", "Resolved At", "Created At"])
    for inc in Incident.objects.filter(tenant=m.tenant):
        writer.writerow([
            inc.pk, inc.title, inc.severity, inc.status, inc.category,
            inc.source_ip or "", inc.affected_host, inc.mitre_tactic, inc.mitre_technique,
            str(inc.assigned_to) if inc.assigned_to else "",
            inc.detected_at, inc.resolved_at, inc.created_at,
        ])
    return response


@login_required
def export_vulnerabilities_csv(request):
    m = _tenant_or_403(request)
    tenant = m.tenant
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="patch_status.csv"'
    writer = csv.writer(response)
    writer.writerow(["Agent ID", "Hostname", "OS Platform", "OS Version",
                     "Patch Status", "CVE Count", "SCA Score", "Last Sync"])
    for p in PatchStatus.objects.filter(tenant=tenant):
        writer.writerow([
            p.agent_id, p.hostname, p.os_platform, p.os_version,
            p.status, p.cve_count, p.sca_score or "", p.last_sync,
        ])
    return response


# ─────────────────────────────────────────────────────────────────────────────
# Vulnerability Scanner (Nuclei + Nikto + ZAP + SQLMap + testssl.sh)
# ─────────────────────────────────────────────────────────────────────────────

# ─────────────────────────────────────────────────────────────────────────────
# Scanner tools (shared by Vuln Scan, Brand Protection and Monitoring pages)
# ─────────────────────────────────────────────────────────────────────────────

PAGE_CATEGORIES = {
    "vuln_scan":       ["vuln", "recon"],
    "brand_protection": ["brand"],
    "monitoring":      ["monitoring"],
}


def _category_allowed(tenant, category):
    from soc.tools import CATEGORY_SERVICE
    from subscriptions.utils import tenant_has_service
    service = CATEGORY_SERVICE.get(category)
    return service is None or tenant_has_service(tenant, service)


def _runner_context(request, m, categories):
    """Template context for soc/partials/tool_runner.html."""
    from soc.models import ScannerTool
    from soc import tenant_config, permissions
    from soc.tools import availability, tool_payload

    tenant = m.tenant
    tools = [t for t in ScannerTool.for_tenant(tenant, include_disabled=False)
             if t.category in categories and tenant_config.tool_enabled_for(tenant, t.key)]
    avail = availability(tools)
    return {
        "runner_tools": [tool_payload(t, avail) for t in tools],
        "runner_categories": categories,
        "runner_category_labels": dict(ScannerTool.CATEGORY_CHOICES),
        "runner_default_target": tenant_config.default_target(tenant) if "vuln" in categories else "",
        "runner_profile": tenant_config.get(tenant, "scan_config")["profile"],
        "runner_can_run": permissions.can(request, m, "run_scans"),
        "runner_can_manage": permissions.can(request, m, "manage_tools"),
    }


def _wants_image(tool):
    """True for tools whose target is a container image (e.g. Trivy), not a host or URL."""
    cmd = f" {tool.command or ''} "
    return tool.key == "trivy" or " image " in cmd or "container image" in (tool.target_hint or "").lower()


def _launch_tool(request, m, categories):
    """Validate a POSTed tool run and start it in the background. Returns JSON."""
    from soc.models import ScannerTool
    from soc import tenant_config, permissions
    from soc.scan_runner import run_scan_async
    from intergration.vulnerability import tool_engine

    tenant = m.tenant
    if not permissions.can(request, m, "run_scans"):
        return JsonResponse({"ok": False, "message": "Your role cannot run scans.", "level": "error"}, status=403)

    key = request.POST.get("tool", "")
    tool = ScannerTool.resolve(key, tenant)
    if (tool is None or not tool.enabled or tool.category not in categories
            or not tenant_config.tool_enabled_for(tenant, key)):
        return JsonResponse({"ok": False, "message": "That tool is not available here.", "level": "error"}, status=400)
    if not _category_allowed(tenant, tool.category):
        return JsonResponse({"ok": False, "message": "Your plan does not include this tool category.",
                             "level": "error"}, status=403)

    target = request.POST.get("target", "").strip() or tenant_config.default_target(tenant)
    if _wants_image(tool) and "://" in target:
        return JsonResponse({"ok": False, "level": "error",
                             "message": f"{tool.name} scans container images (e.g. nginx:1.25 or "
                                        f"ghcr.io/org/app:tag), not website URLs. Run it from Container "
                                        f"Scans or enter an image name."}, status=400)
    options = tenant_config.scan_options(tenant, profile=request.POST.get("profile") or None)
    for opt in ("severity", "level", "risk", "port"):
        if request.POST.get(opt):
            options[opt] = request.POST[opt]
    if request.POST.get("ssl") == "on":
        options["ssl"] = True

    # Per-run command edit: only used when it differs from the saved command.
    command = request.POST.get("command")
    if command is not None:
        command = command.strip()
        if command == (tool.command or "").strip():
            command = None
        elif not permissions.can(request, m, "manage_tools"):
            return JsonResponse({"ok": False, "level": "error",
                                 "message": "Custom commands are limited to IntelData administrators. "
                                            "Reset the command to the saved one and run again."}, status=403)
        elif len(command) > 4000:
            return JsonResponse({"ok": False, "message": "Command is too long.", "level": "error"}, status=400)
    try:
        if tool.runner == "docker":
            tool_engine.validate_target(target)
            tool_engine.render_args(command if command is not None else tool.command,
                                    tool_engine.build_context(tool, target, options))
        elif not target:
            raise tool_engine.ToolError("Please enter a target.")
    except (tool_engine.ToolError, ValueError) as exc:
        return JsonResponse({"ok": False, "message": str(exc), "level": "error"}, status=400)

    scan = VulnScan.objects.create(tenant=tenant, tool=tool.key, target=target,
                                   status="running", initiated_by=request.user)
    AuditLog.objects.create(
        tenant=tenant, user=request.user, action="scan_run",
        detail=f"{tool.name} against {target}" + (" (custom command)" if command is not None else ""),
        ip_address=request.META.get("REMOTE_ADDR"),
    )
    run_scan_async(scan.id, tool.key, target, options, command=command)
    return JsonResponse({
        "ok": True, "scan_id": scan.id, "tool": tool.name, "target": target, "status": scan.status,
        "message": f"{tool.name} started against {target}. Results update below automatically.",
        "level": "info",
    })


@login_required
def api_tool_run(request):
    """POST: run a tool from any page. ``page`` decides which categories are allowed."""
    if request.method != "POST":
        return JsonResponse({"ok": False, "message": "POST required."}, status=405)
    m = _tenant_or_403(request)
    categories = PAGE_CATEGORIES.get(request.POST.get("page", ""), [])
    return _launch_tool(request, m, categories)


@login_required
def api_tool_preview(request):
    """POST: show the exact docker command a tool would run (nothing is executed)."""
    from soc.models import ScannerTool
    from soc import tenant_config
    from intergration.vulnerability import tool_engine

    m = _tenant_or_403(request)
    tool = ScannerTool.resolve(request.POST.get("tool", ""), m.tenant)
    if tool is None:
        return JsonResponse({"ok": False, "error": "Unknown tool."}, status=404)
    # Unsaved edits from the Settings tool form are previewed on a copy.
    for f in ("image", "output_mount", "mem_limit"):
        if f in request.POST:
            setattr(tool, f, request.POST[f].strip())
    if "read_only" in request.POST:
        tool.read_only = request.POST.get("read_only") in ("on", "true", "1")
    options = tenant_config.scan_options(m.tenant, profile=request.POST.get("profile") or None)
    for opt in ("severity", "level", "risk", "port"):
        if request.POST.get(opt):
            options[opt] = request.POST[opt]
    target = request.POST.get("target", "").strip() or tenant_config.default_target(m.tenant) or "example.com"
    try:
        cmd = tool_engine.preview(tool, target, options, command=request.POST.get("command"))
    except (tool_engine.ToolError, ValueError) as exc:
        return JsonResponse({"ok": False, "error": str(exc)})
    return JsonResponse({"ok": True, "command": cmd})


@login_required
@require_service("vuln_scanning", "Vulnerability scanning")
def vuln_scan_view(request):
    m = _tenant_or_403(request)
    categories = PAGE_CATEGORIES["vuln_scan"]

    if request.method == "POST":
        resp = _launch_tool(request, m, categories)
        if request.headers.get("X-Requested-With") == "XMLHttpRequest":
            return resp
        data = json.loads(resp.content)
        getattr(messages, "info" if data.get("ok") else "error")(request, data.get("message", ""))
        from django.urls import reverse
        return redirect(reverse("vuln_scan") + "#scan-history")

    from intergration.vulnerability import docker_runner
    ctx = _runner_context(request, m, categories)
    ctx.update({"membership": m, "runner_page": "vuln_scan",
                "docker_enabled": docker_runner.docker_available()})
    return render(request, "soc/vuln_scan.html", ctx)


# ─────────────────────────────────────────────────────────────────────────────
# Vulnerability Management (tracked findings from the Vuln Scanner)
# ─────────────────────────────────────────────────────────────────────────────

_VM_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _vm_filtered(request, tenant):
    from django.db.models import Q
    from soc.models import Vulnerability
    g = request.GET
    qs = Vulnerability.objects.filter(tenant=tenant).select_related("assigned_to", "incident")
    status = g.get("status", "active")
    if status == "active":
        qs = qs.filter(status__in=Vulnerability.ACTIVE_STATUSES)
    elif status == "closed":
        qs = qs.exclude(status__in=Vulnerability.ACTIVE_STATUSES)
    elif status in dict(Vulnerability.STATUS_CHOICES):
        qs = qs.filter(status=status)
    if g.get("severity") in _VM_SEV_RANK:
        qs = qs.filter(severity=g["severity"])
    if g.get("tool"):
        qs = qs.filter(tool=g["tool"])
    if g.get("target"):
        qs = qs.filter(target=g["target"])
    if g.get("assignee") == "me":
        qs = qs.filter(assigned_to=request.user)
    elif g.get("assignee") == "none":
        qs = qs.filter(assigned_to__isnull=True)
    elif (g.get("assignee") or "").isdigit():
        qs = qs.filter(assigned_to_id=int(g["assignee"]))
    if g.get("overdue"):
        qs = qs.filter(status__in=Vulnerability.ACTIVE_STATUSES, due_date__lt=timezone.localdate())
    if g.get("cve"):
        qs = qs.exclude(cve="")
    if g.get("kev"):   # only CVEs on the CISA Known Exploited list
        from soc.vuln_mgmt import kev_cves
        rows = [(pk, [c.strip().upper() for c in cve.split(",") if c.strip()])
                for pk, cve in qs.exclude(cve="").values_list("pk", "cve")[:20000]]
        kev = kev_cves(c for _, cves in rows for c in cves)
        qs = qs.filter(pk__in=[pk for pk, cves in rows if kev.intersection(cves)])
    q = (g.get("q") or "").strip()
    if q:
        qs = qs.filter(Q(title__icontains=q) | Q(cve__icontains=q) | Q(target__icontains=q)
                       | Q(location__icontains=q) | Q(template_id__icontains=q) | Q(description__icontains=q))
    return qs, status


def _vm_sorted(rows, sort):
    if sort == "due":
        return sorted(rows, key=lambda v: (v.due_date is None, v.due_date or timezone.localdate()))
    if sort == "first_seen":
        return sorted(rows, key=lambda v: v.first_seen)
    if sort == "last_seen":
        return sorted(rows, key=lambda v: v.last_seen, reverse=True)
    # Default: risk — known-exploited first, then severity, then overdue, then CVSS.
    return sorted(rows, key=lambda v: (not v.kev, _VM_SEV_RANK.get(v.severity, 9), not v.overdue,
                                       -(v.cvss or 0), v.due_date or timezone.localdate()))


@login_required
@require_service("vuln_scanning", "Vulnerability management")
def vuln_management_view(request):
    from datetime import timedelta
    from django.core.paginator import Paginator
    from django.db.models import Avg, Count, F, Q
    from soc import permissions, vuln_mgmt
    from soc.models import Vulnerability, ScannerTool

    m = _tenant_or_403(request)
    tenant = m.tenant
    can_edit = permissions.can(request, m, "incidents")
    now = timezone.now()
    team = list(TenantUser.objects.filter(tenant=tenant).select_related("user").order_by("user__username"))
    team_ids = {tu.user_id for tu in team}

    if request.method == "POST":
        action = request.POST.get("action", "")
        back = request.POST.get("next") or reverse("vuln_management")
        if not back.startswith("/"):
            back = reverse("vuln_management")
        ip = request.META.get("REMOTE_ADDR")
        if action == "sync":
            permissions.require(request, m, "run_scans")
            w = vuln_mgmt.sync_wazuh_vulnerabilities(tenant, force=True)
            if w["error"] and w["error"] != "not_configured":
                messages.error(request, f"Couldn't read endpoint vulnerabilities from Wazuh: {w['error']}")
            elif w["agents"]:
                messages.success(request, f"Endpoints ({w['agents']} agent(s)): {w['new']} new, {w['updated']} still present, "
                                          f"{w['reopened']} reopened, {w['fixed']} fixed.")
            r = vuln_mgmt.sync_tenant(tenant)
            AuditLog.objects.create(tenant=tenant, user=request.user, action="vuln_update",
                                    detail=f"Synced from {r['scans']} scan(s): {r['new']} new, {r['fixed']} fixed",
                                    ip_address=ip)
            info = vuln_mgmt.scan_summary(tenant)
            if not info["done"]:
                if not w["agents"]:
                    messages.info(request, "No finished scans yet — run a vulnerability scan first (Run a scan →).")
            elif not r["scans"]:
                messages.info(request, f"Nothing to import: your {info['done']} finished scan(s) came from discovery tools "
                                       f"({', '.join(info['other_tools'])}), which don't report vulnerabilities. "
                                       "Run a vulnerability scanner such as Nuclei, Nikto or ZAP.")
            else:
                skipped = (f" Skipped {info['other']} discovery scan(s) ({', '.join(info['other_tools'])})."
                           if info["other"] else "")
                messages.success(request, f"Checked {r['scans']} vulnerability scan(s): {r['new']} new, "
                                          f"{r['updated']} seen again, {r['reopened']} reopened, {r['fixed']} fixed.{skipped}")
            return redirect(back)
        if not can_edit:
            messages.error(request, "Your role can view vulnerabilities but not change them.")
            return redirect(back)

        ids = [int(i) for i in request.POST.getlist("ids") if i.isdigit()][:1000]
        vulns = list(Vulnerability.objects.filter(tenant=tenant, pk__in=ids))
        if not vulns:
            messages.error(request, "Select at least one vulnerability.")
            return redirect(back)

        if action == "update":
            status = request.POST.get("status", "")
            assignee = request.POST.get("assigned_to", "keep")
            due = request.POST.get("due_date", "").strip()
            note = request.POST.get("note", "").strip()[:2000]
            if status and status not in dict(Vulnerability.STATUS_CHOICES):
                status = ""
            if assignee not in ("keep", "") and not (assignee.isdigit() and int(assignee) in team_ids):
                messages.error(request, "Pick someone from your organisation.")
                return redirect(back)
            due_date = None
            if due:
                from datetime import date
                try:
                    due_date = date.fromisoformat(due)
                except ValueError:
                    messages.error(request, "Due date must be a date.")
                    return redirect(back)
            changed = []
            for v in vulns:
                parts = []
                if status and status != v.status:
                    parts.append(f"status {v.get_status_display()} → {dict(Vulnerability.STATUS_CHOICES)[status]}")
                    v.status = status
                    v.resolved_at = None if status in Vulnerability.ACTIVE_STATUSES else (v.resolved_at or now)
                if assignee != "keep":
                    new_id = int(assignee) if assignee else None
                    if new_id != v.assigned_to_id:
                        v.assigned_to_id = new_id
                        parts.append("assignee changed")
                if due_date and due_date != v.due_date:
                    v.due_date = due_date
                    parts.append(f"due {due_date:%Y-%m-%d}")
                if note:
                    parts.append("note")
                if parts:
                    stamp = f"[{now:%Y-%m-%d}] {request.user.get_username()}: {'; '.join(parts)}"
                    v.notes = (v.notes + "\n" + stamp + (f" — {note}" if note else "")).strip()
                    v.save()
                    changed.append(v)
            if changed:
                AuditLog.objects.create(tenant=tenant, user=request.user, action="vuln_update",
                                        detail=f"Updated {len(changed)} vulnerabilit{'y' if len(changed) == 1 else 'ies'}: "
                                               + ", ".join(f"#{v.pk}" for v in changed[:20]), ip_address=ip)
                messages.success(request, f"Updated {len(changed)} vulnerabilit{'y' if len(changed) == 1 else 'ies'}.")
            else:
                messages.info(request, "Nothing to change.")
            return redirect(back)

        if action == "create_incident":
            vulns.sort(key=lambda v: _VM_SEV_RANK.get(v.severity, 9))
            top = vulns[0]
            targets = sorted({v.target for v in vulns})
            title = (f"Vulnerability: {top.title} on {top.target}" if len(vulns) == 1
                     else f"{len(vulns)} vulnerabilities on {', '.join(targets[:3])}{'…' if len(targets) > 3 else ''}")
            lines = [f"- #{v.pk} [{v.severity}] {v.title}" + (f" ({v.cve})" if v.cve else "")
                     + (f" — {v.location}" if v.location else "") for v in vulns[:50]]
            inc = Incident.objects.create(
                tenant=tenant, title=title[:300],
                severity=top.severity if top.severity in dict(Incident.SEVERITY_CHOICES) else "medium",
                category="vuln", affected_host=top.target[:255], assigned_to=top.assigned_to or request.user,
                detected_at=now,
                description="Raised from Vulnerability Management.\n\n" + "\n".join(lines))
            Vulnerability.objects.filter(pk__in=[v.pk for v in vulns]).update(incident=inc)
            AuditLog.objects.create(tenant=tenant, user=request.user, action="incident_create",
                                    detail=f"#{inc.pk} from {len(vulns)} vulnerabilit{'y' if len(vulns) == 1 else 'ies'}",
                                    ip_address=ip)
            try:
                from soc import notify
                notify.notify_incident(inc)
            except Exception:
                pass
            messages.success(request, f"Incident #{inc.pk} created.")
            return redirect("incident_detail", pk=inc.pk)

        messages.error(request, "Unknown action.")
        return redirect(back)

    # ── GET ────────────────────────────────────────────────────────────────
    try:
        vuln_mgmt.sync_wazuh_vulnerabilities(tenant)   # endpoint CVEs; throttled to every 10 min
    except Exception:
        logger.exception("Wazuh vulnerability sync failed")
    all_qs = Vulnerability.objects.filter(tenant=tenant)
    active = all_qs.filter(status__in=Vulnerability.ACTIVE_STATUSES)
    today = timezone.localdate()
    sev_counts = dict(active.values_list("severity").annotate(n=Count("id")))
    fixed_30 = all_qs.filter(status="fixed", resolved_at__gte=now - timedelta(days=30))
    mttr = fixed_30.annotate(d=F("resolved_at") - F("first_seen")).aggregate(a=Avg("d"))["a"]
    active_cves = [[c.strip() for c in row.split(",") if c.strip()]
                   for row in active.exclude(cve="").values_list("cve", flat=True)]
    kev_active = vuln_mgmt.kev_cves(c for row in active_cves for c in row)
    stats = {
        "active": active.count(),
        "critical": sev_counts.get("critical", 0), "high": sev_counts.get("high", 0),
        "medium": sev_counts.get("medium", 0), "low": sev_counts.get("low", 0),
        "overdue": active.filter(due_date__lt=today).count(),
        "due_week": active.filter(due_date__gte=today, due_date__lte=today + timedelta(days=7)).count(),
        "unassigned": active.filter(assigned_to__isnull=True).count(),
        "new_7": all_qs.filter(first_seen__gte=now - timedelta(days=7)).count(),
        "fixed_30": fixed_30.count(),
        "mttr_days": round(mttr.total_seconds() / 86400, 1) if mttr else None,
        "kev": sum(1 for row in active_cves if kev_active.intersection(row)),
        "total": all_qs.count(),
        "accepted": all_qs.filter(status="accepted").count(),
        "false_positive": all_qs.filter(status="false_positive").count(),
    }
    sev_max = max([stats[s] for s in ("critical", "high", "medium", "low")] + [1])

    qs, status = _vm_filtered(request, tenant)
    rows = list(qs[:5000])
    kev_set = vuln_mgmt.kev_cves(c for v in rows for c in v.cve_list)
    for v in rows:
        v.kev = any(c in kev_set for c in v.cve_list)
        v.days_open = ((v.resolved_at or now) - v.first_seen).days
        v.due_soon = bool(v.is_active and v.due_date and today <= v.due_date <= today + timedelta(days=7))
    if request.GET.get("kev"):
        rows = [v for v in rows if v.kev]
    sort = request.GET.get("sort", "risk")
    rows = _vm_sorted(rows, sort)
    page = Paginator(rows, 50).get_page(request.GET.get("page"))

    by_target = (active.values("target").annotate(
        n=Count("id"), crit=Count("id", filter=Q(severity="critical")), high=Count("id", filter=Q(severity="high")))
        .order_by("-crit", "-high", "-n")[:8])
    by_target = [{**t, "rest": t["n"] - t["crit"] - t["high"]} for t in by_target]
    target_max = max([t["n"] for t in by_target] + [1])
    tools = sorted(set(all_qs.values_list("tool", flat=True)))
    params = request.GET.copy()
    params.pop("page", None)

    return render(request, "soc/vuln_management.html", {
        "membership": m, "stats": stats, "sev_max": sev_max, "page": page, "status": status,
        "scan_info": vuln_mgmt.scan_summary(tenant) if not stats["total"] else {},
        "sort": sort, "by_target": by_target, "target_max": target_max, "team": team, "can_edit": can_edit,
        "sev_rows": [(sv, stats[sv]) for sv in ("critical", "high", "medium", "low")],
        "severities": list(_VM_SEV_RANK),
        "status_tabs": [("active", "Open & in progress"), ("open", "Open"), ("in_progress", "In progress"),
                        ("fixed", "Fixed"), ("accepted", "Risk accepted"), ("false_positive", "False positive"),
                        ("all", "All")],
        "can_sync": permissions.can(request, m, "run_scans"),
        "tools": [(t, ScannerTool.display_name(t, tenant.pk)) for t in tools],
        "targets": sorted(set(all_qs.values_list("target", flat=True)))[:200],
        "status_choices": Vulnerability.STATUS_CHOICES, "sla_days": Vulnerability.SLA_DAYS,
        "f": request.GET, "qs": params.urlencode(), "today": today,
        "filtered": any(request.GET.get(k) for k in ("severity", "tool", "target", "assignee", "overdue", "cve", "kev", "q"))
                    or status != "active",
    })


@login_required
def export_vuln_management_csv(request):
    m = _tenant_or_403(request)
    qs, _status = _vm_filtered(request, m.tenant)
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = f'attachment; filename="vulnerabilities_{timezone.localdate():%Y%m%d}.csv"'
    w = csv.writer(response)
    w.writerow(["ID", "Severity", "Title", "CVE", "CVSS", "Status", "Target", "Location", "Tool",
                "Assigned to", "Due date", "Overdue", "First seen", "Last seen", "Resolved", "Times seen",
                "Incident", "Solution"])
    rows = sorted(qs.order_by("-last_seen")[:20000], key=lambda v: _VM_SEV_RANK.get(v.severity, 9))
    for v in rows:
        w.writerow([v.pk, v.severity, v.title, v.cve, v.cvss or "", v.get_status_display(), v.target,
                    v.location, v.tool, v.assigned_to.get_username() if v.assigned_to else "",
                    v.due_date or "", "yes" if v.overdue else "", f"{v.first_seen:%Y-%m-%d %H:%M}",
                    f"{v.last_seen:%Y-%m-%d %H:%M}", f"{v.resolved_at:%Y-%m-%d}" if v.resolved_at else "",
                    v.occurrences, f"#{v.incident_id}" if v.incident_id else "", v.solution[:500]])
    AuditLog.objects.create(tenant=m.tenant, user=request.user, action="report_export",
                            detail="Vulnerability management CSV", ip_address=request.META.get("REMOTE_ADDR"))
    return response

@login_or_token
def api_monitors(request):
    """JSON list of the tenant's monitor checks + summary, for the AJAX UI."""
    m = _tenant_or_403(request)
    checks = MonitorCheck.objects.filter(tenant=m.tenant).order_by("name")
    rows = [{
        "id": c.pk, "name": c.name, "target": c.target,
        "type": c.get_check_type_display(), "status": c.status,
        "response_ms": c.response_ms,
        "last_check": c.last_check.strftime("%H:%M:%S") if c.last_check else "—",
    } for c in checks]
    return JsonResponse({
        "checks": rows,
        "stats": {
            "total": len(rows),
            "up": sum(1 for r in rows if r["status"] == "up"),
            "down": sum(1 for r in rows if r["status"] == "down"),
            "degraded": sum(1 for r in rows if r["status"] == "degraded"),
        },
    })


@login_or_token
def api_scan_status(request):
    """JSON status for the tenant's scans so tool pages can poll.

    ``?page=monitoring`` (or brand_protection / vuln_scan) limits the list to
    that page's tool categories.
    """
    from soc.models import ScannerTool
    m = _tenant_or_403(request)
    scan_id = request.GET.get("id")
    qs = VulnScan.objects.filter(tenant=m.tenant)
    if scan_id:
        qs = qs.filter(pk=scan_id)
    tools = {t.key: t for t in ScannerTool.for_tenant(m.tenant)}
    cats = PAGE_CATEGORIES.get(request.GET.get("page", ""))
    if cats:
        qs = qs.filter(tool__in=[k for k, t in tools.items() if t.category in cats])
    scans = []
    for s in qs.select_related("initiated_by").order_by("-created_at")[:50]:
        report = s.report if isinstance(s.report, dict) else {}
        findings = report.get("findings", [])
        t = tools.get(s.tool)
        scans.append({
            "id": s.id, "tool": s.tool, "tool_display": t.name if t else s.tool,
            "icon": t.icon if t else "🧰",
            "target": s.target, "status": s.status, "status_display": s.get_status_display(),
            "critical": s.critical, "high": s.high, "medium": s.medium, "low": s.low,
            "total": s.total, "error": s.error_msg[:300] if s.error_msg else "",
            "when": s.scanned_at.strftime("%d %b %Y %H:%M") if s.scanned_at else "",
            "by": s.initiated_by.username if s.initiated_by else "scheduler",
            "command": s.command or report.get("command", ""),
            "output": (report.get("raw_output") or report.get("raw_stderr") or report.get("raw") or "")[-4000:],
            "findings": [
                {"severity": f.get("severity", "info"),
                 "id": f.get("template_id") or f.get("name") or "finding",
                 "description": (f.get("description") or f.get("finding") or "")[:200]}
                for f in findings[:8] if isinstance(f, dict)
            ],
            "more": max(0, len(findings) - 8),
        })
    running = sum(1 for s in scans if s["status"] in ("running", "pending"))
    return JsonResponse({"scans": scans, "running": running})


# ─────────────────────────────────────────────────────────────────────────────
# OpenCTI Intelligence Hub
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def opencti_view(request):
    from django.core.cache import cache
    from intergration.threat_intel.opencti_client import get_opencti_client, OpenCTIError
    from soc.models import Vulnerability

    m = _tenant_or_403(request)
    tenant = m.tenant
    query = request.GET.get("q", "").strip()[:200]
    ctx = {"membership": m, "query": query, "connected": False, "error": None, "stats": {},
           "reports": [], "intrusion_sets": [], "results": [], "env_vulns": [], "version": "",
           "is_platform": getattr(request.user, "is_platform_admin", False) or request.user.is_superuser,
           "opencti_public_url": getattr(settings_mod, "OPENCTI_PUBLIC_URL", "")}

    client = get_opencti_client()
    if client is None:
        return render(request, "soc/opencti.html", ctx)
    try:
        # The overview is shared intel (same for every tenant): cache it briefly.
        overview = cache.get("opencti:overview")
        if overview is None:
            overview = {"version": client.ping(), "stats": client.counts(),
                        "reports": client.recent_reports(limit=10), "intrusion_sets": client.intrusion_sets(12)}
            cache.set("opencti:overview", overview, 120)
        ctx.update(overview)
        ctx["connected"] = True
        if query:
            ctx["results"] = client.search(query, first=30)
        # Your open CVEs, enriched with OpenCTI's knowledge (CVSS, EPSS, KEV).
        cves = {c.strip().upper() for row in Vulnerability.objects.filter(
                    tenant=tenant, status__in=Vulnerability.ACTIVE_STATUSES).exclude(cve="")
                .values_list("cve", flat=True) for c in row.split(",") if c.strip()}
        if cves:
            known = {v["name"].upper(): v for v in client.vulnerabilities_by_cve(cves)}
            ctx["env_vulns"] = sorted(known.values(), key=lambda v: (not v.get("x_opencti_cisa_kev"),
                                                                    -(v.get("x_opencti_cvss_base_score") or 0)))
            ctx["env_cves"] = len(cves)
    except OpenCTIError as exc:
        ctx["error"] = str(exc)
    return render(request, "soc/opencti.html", ctx)


# ─────────────────────────────────────────────────────────────────────────────
# User Management
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def users_management_view(request):
    from soc import permissions
    m = _tenant_or_403(request)
    permissions.require(request, m, "manage_users")
    tenant = m.tenant

    if request.method == "POST":
        action = request.POST.get("action")
        P = request.POST
        if action == "invite":
            level, msg = _invite_user(tenant, P.get("username", "").strip(),
                                      P.get("email", "").strip(), P.get("role", "readonly"))
        elif action == "change_role":
            level, msg = _change_role(tenant, P.get("tu_id"), P.get("role"))
        elif action == "remove":
            level, msg = _remove_user(tenant, P.get("tu_id"), request.user)
        else:
            level, msg = "error", "Unknown action."
        if level == "success":
            AuditLog.objects.create(tenant=tenant, user=request.user, action="settings_change",
                                    detail=msg, ip_address=request.META.get("REMOTE_ADDR"))
        getattr(messages, level)(request, msg)
        return redirect("users_management")

    team = TenantUser.objects.filter(tenant=tenant).select_related("user").order_by("role", "user__username")
    return render(request, "soc/users_management.html", {
        "team":      team,
        "membership": m,
        "roles":     TenantUser.ROLE_CHOICES,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Settings / Integrations
# ─────────────────────────────────────────────────────────────────────────────

# All integration types with their metadata
INTEGRATION_META = {
    # ── SIEM / Core (top tools) ──────────────────────────────────────────
    "wazuh":        {"label": "Wazuh SIEM",       "icon": "shield",  "group": "SIEM",         "fields": ["base_url", "port", "username", "password"], "desc": "Security information & event management + XDR"},
    "wazuh_indexer":{"label": "Wazuh Indexer (alerts)", "icon": "database", "group": "SIEM", "fields": ["base_url", "port", "username", "password"], "port": 9200, "desc": "Where Wazuh 4.x stores alerts (OpenSearch, port 9200) — needed for the Alerts page"},
    "elastic":      {"label": "Elastic Security", "icon": "database","group": "SIEM",         "fields": ["base_url", "username", "password"], "desc": "Elastic SIEM / ELK detections"},
    "splunk":       {"label": "Splunk",           "icon": "database","group": "SIEM",         "fields": ["base_url", "token"], "desc": "Enterprise SIEM & log analytics"},
    "graylog":      {"label": "Graylog",          "icon": "layers",  "group": "SIEM",         "fields": ["base_url", "token"], "desc": "Centralised log management"},
    "securityonion":{"label": "Security Onion",   "icon": "shield",  "group": "SIEM",         "fields": ["base_url", "username", "password"], "desc": "Threat hunting & NSM distro"},
    "suricata":     {"label": "Suricata IDS",     "icon": "activity","group": "SIEM",         "fields": ["base_url"], "desc": "Network IDS/IPS (EVE JSON)"},
    "zeek":         {"label": "Zeek",             "icon": "activity","group": "SIEM",         "fields": ["base_url"], "desc": "Network security monitor"},
    "sigma":        {"label": "Sigma Rules",      "icon": "file",    "group": "SIEM",         "fields": ["base_url"], "desc": "Generic detection-rule format"},
    "chronicle":    {"label": "Google SecOps",    "icon": "cloud",   "group": "SIEM",         "fields": ["base_url", "token"], "desc": "Chronicle cloud SIEM"},
    "sentinel":     {"label": "Microsoft Sentinel","icon": "cloud",  "group": "SIEM",         "fields": ["base_url", "token"], "desc": "Azure cloud-native SIEM"},

    # ── Threat Intelligence (top tools) ──────────────────────────────────
    "virustotal":   {"label": "VirusTotal",       "icon": "search",  "group": "Threat Intel", "fields": ["token"], "desc": "File/URL/IP malware reputation"},
    "shodan":       {"label": "Shodan",           "icon": "globe",   "group": "Threat Intel", "fields": ["token"], "desc": "Internet-wide device intelligence"},
    "greynoise":    {"label": "GreyNoise",        "icon": "wifi",    "group": "Threat Intel", "fields": ["token"], "desc": "Internet background-noise analysis"},
    "abuseipdb":    {"label": "AbuseIPDB",        "icon": "flag",    "group": "Threat Intel", "fields": ["token"], "desc": "IP abuse & blocklist database"},
    "otx":          {"label": "AlienVault OTX",   "icon": "rss",     "group": "Threat Intel", "fields": ["token"], "desc": "Open threat exchange indicators"},
    "urlscan":      {"label": "URLScan.io",       "icon": "link",    "group": "Threat Intel", "fields": ["token"], "desc": "Website scanning & analysis"},
    "misp":         {"label": "MISP",             "icon": "share-2", "group": "Threat Intel", "fields": ["base_url", "token"], "desc": "Threat-intel sharing platform"},
    "opencti":      {"label": "OpenCTI",          "icon": "layers",  "group": "Threat Intel", "fields": ["base_url", "token"], "desc": "Cyber threat-intelligence platform"},
    "censys":       {"label": "Censys",           "icon": "globe",   "group": "Threat Intel", "fields": ["username", "token"], "desc": "Internet asset & host intel"},
    "threatfox":    {"label": "ThreatFox",        "icon": "flag",    "group": "Threat Intel", "fields": ["token"], "desc": "abuse.ch IOC database"},
    "pulsedive":    {"label": "Pulsedive",        "icon": "activity","group": "Threat Intel", "fields": ["token"], "desc": "Community threat intelligence"},

    # ── Vulnerability Scanning (top tools) ───────────────────────────────
    "nuclei":       {"label": "Nuclei",           "icon": "zap",     "group": "Vulnerability","fields": [], "desc": "Template-based scanner (on-demand Docker)"},
    "zap":          {"label": "OWASP ZAP",        "icon": "zap",     "group": "Vulnerability","fields": ["base_url", "token"], "desc": "Web-app DAST scanner"},
    "openvas":      {"label": "OpenVAS / GVM",    "icon": "activity","group": "Vulnerability","fields": ["base_url", "username", "password"], "desc": "Network vulnerability scanner"},
    "nikto":        {"label": "Nikto",            "icon": "search",  "group": "Vulnerability","fields": [], "desc": "Web-server scanner (on-demand Docker)"},
    "trivy":        {"label": "Trivy",            "icon": "box",     "group": "Vulnerability","fields": [], "desc": "Container & filesystem CVE scanner"},
    "nmap":         {"label": "Nmap",             "icon": "activity","group": "Vulnerability","fields": [], "desc": "Port & service scanner (on-demand Docker)"},
    "nessus":       {"label": "Tenable Nessus",   "icon": "shield",  "group": "Vulnerability","fields": ["base_url", "token"], "desc": "Commercial vulnerability scanner"},
    "wpscan":       {"label": "WPScan",           "icon": "search",  "group": "Vulnerability","fields": ["token"], "desc": "WordPress vulnerability scanner"},
    "semgrep":      {"label": "Semgrep",          "icon": "code",    "group": "Vulnerability","fields": ["token"], "desc": "Static analysis / SAST"},
    "qualys":       {"label": "Qualys",           "icon": "cloud",   "group": "Vulnerability","fields": ["base_url", "username", "password"], "desc": "Cloud vulnerability management"},

    # ── Monitoring (top tools) ───────────────────────────────────────────
    "uptime_kuma":  {"label": "Uptime Kuma",      "icon": "heart",   "group": "Monitoring",   "fields": ["base_url", "token"], "desc": "Self-hosted uptime monitoring"},
    "netdata":      {"label": "Netdata",          "icon": "bar-chart","group": "Monitoring",  "fields": ["base_url", "token"], "desc": "Real-time performance monitoring"},
    "grafana":      {"label": "Grafana",          "icon": "trending-up","group": "Monitoring","fields": ["base_url", "token"], "desc": "Metrics dashboards & alerting"},
    "zabbix":       {"label": "Zabbix",           "icon": "monitor", "group": "Monitoring",   "fields": ["base_url", "token"], "desc": "Enterprise monitoring"},
    "prometheus":   {"label": "Prometheus",       "icon": "database","group": "Monitoring",   "fields": ["base_url"], "desc": "Metrics collection & alerting"},
    "nagios":       {"label": "Nagios",           "icon": "monitor", "group": "Monitoring",   "fields": ["base_url", "token"], "desc": "Infrastructure monitoring"},
    "checkmk":      {"label": "Checkmk",          "icon": "monitor", "group": "Monitoring",   "fields": ["base_url", "token"], "desc": "IT infrastructure monitoring"},
    "datadog":      {"label": "Datadog",          "icon": "cloud",   "group": "Monitoring",   "fields": ["token"], "desc": "Cloud monitoring & observability"},
    "librenms":     {"label": "LibreNMS",         "icon": "activity","group": "Monitoring",   "fields": ["base_url", "token"], "desc": "Network monitoring (SNMP)"},
    "cacti":        {"label": "Cacti",            "icon": "bar-chart","group": "Monitoring",  "fields": ["base_url", "token"], "desc": "Graphing & RRDtool monitoring"},

    # ── Incident Response / SOAR (top tools) ─────────────────────────────
    "thehive":      {"label": "TheHive",          "icon": "briefcase","group": "Incident Response","fields": ["base_url", "token"], "desc": "Incident-response case management"},
    "shuffle":      {"label": "Shuffle SOAR",     "icon": "repeat",  "group": "Incident Response","fields": ["base_url", "token"], "desc": "Security orchestration & automation"},
    "cortex":       {"label": "Cortex",           "icon": "cpu",     "group": "Incident Response","fields": ["base_url", "token"], "desc": "Observable analysis engine"},
    "velociraptor": {"label": "Velociraptor",     "icon": "search",  "group": "Incident Response","fields": ["base_url", "token"], "desc": "Endpoint DFIR & hunting"},
    "iris":         {"label": "DFIR-IRIS",        "icon": "briefcase","group": "Incident Response","fields": ["base_url", "token"], "desc": "Collaborative IR platform"},
    "timesketch":   {"label": "Timesketch",       "icon": "clock",   "group": "Incident Response","fields": ["base_url", "token"], "desc": "Forensic timeline analysis"},
    "pagerduty":    {"label": "PagerDuty",        "icon": "bell",    "group": "Incident Response","fields": ["token"], "desc": "On-call & incident alerting"},
    "opsgenie":     {"label": "Opsgenie",         "icon": "bell",    "group": "Incident Response","fields": ["token"], "desc": "Alerting & on-call management"},
    "slack":        {"label": "Slack",            "icon": "message", "group": "Incident Response","fields": ["token"], "desc": "ChatOps notifications (webhook)"},
    "jira":         {"label": "Jira",             "icon": "briefcase","group": "Incident Response","fields": ["base_url", "username", "token"], "desc": "Ticketing & issue tracking"},

    # ── Brand Protection (top tools) ─────────────────────────────────────
    "dnstwist":     {"label": "dnstwist",         "icon": "globe",   "group": "Brand Protection", "fields": [], "desc": "Typosquat / lookalike domain detection (built-in)"},
    "certstream":   {"label": "CertStream / CT",  "icon": "shield",  "group": "Brand Protection", "fields": ["base_url"], "desc": "Certificate-transparency monitoring (built-in)"},
    "phishtank":    {"label": "PhishTank",        "icon": "flag",    "group": "Brand Protection", "fields": ["token"], "desc": "Phishing URL verification"},
    "openphish":    {"label": "OpenPhish",        "icon": "flag",    "group": "Brand Protection", "fields": ["token"], "desc": "Phishing intelligence feed"},
    "urlhaus":      {"label": "URLhaus",          "icon": "link",    "group": "Brand Protection", "fields": [], "desc": "abuse.ch malicious-URL feed (built-in)"},
    "whoisxmlapi":  {"label": "WHOIS XML API",    "icon": "globe",   "group": "Brand Protection", "fields": ["token"], "desc": "Domain registration / WHOIS"},
    "urlscanio_bp": {"label": "URLScan.io (Brand)","icon": "link",   "group": "Brand Protection", "fields": ["token"], "desc": "Scan suspicious brand-abuse URLs"},
    "phishstats":   {"label": "PhishStats",       "icon": "flag",    "group": "Brand Protection", "fields": [], "desc": "Real-time phishing stats feed (built-in)"},
    "spur":         {"label": "Spur",             "icon": "wifi",    "group": "Brand Protection", "fields": ["token"], "desc": "Anonymous-infra / VPN detection"},
    "rdap":         {"label": "RDAP",             "icon": "globe",   "group": "Brand Protection", "fields": [], "desc": "Registration data lookup (built-in)"},
}

def _integration_status(group):
    """Status rows for every integration in an INTEGRATION_META group."""
    from intergration.models import PlatformIntegration
    pis = {pi.integration_type: pi for pi in PlatformIntegration.objects.filter(
        integration_type__in=[k for k, v in INTEGRATION_META.items() if v["group"] == group])}
    rows = []
    for itype, meta in INTEGRATION_META.items():
        if meta["group"] != group:
            continue
        pi = pis.get(itype)
        if pi and pi.enabled:
            state = "active"
        elif pi:
            state = "disabled"
        else:
            state = "builtin" if not meta["fields"] else "unconfigured"
        rows.append({"type": itype, "label": meta["label"], "desc": meta["desc"],
                     "state": state, "needs_key": "token" in meta["fields"]})
    return rows


FIELD_LABELS = {
    "base_url":  "Base URL",
    "port":      "Port",
    "username":  "Username",
    "password":  "Password",
    "token":     "API Key / Token",
}


# ── Team helpers (shared by Settings → Users and the Users page) ────────────

def _invite_user(tenant, username, email, role):
    """Add or update a member. Returns (level, message)."""
    from accounts.models import User as SocUser
    if role not in dict(TenantUser.ROLE_CHOICES):
        return "error", "Invalid role."
    if not (username or email):
        return "error", "Enter a username or email."
    user = (SocUser.objects.filter(email__iexact=email) if email
            else SocUser.objects.filter(username=username)).first()
    existing = user and TenantUser.objects.filter(tenant=tenant, user=user).first()
    if not existing:
        ok, current, limit = within_user_limit(tenant)
        if not ok:
            return "error", f"Your plan allows {limit} users ({current} in use). Upgrade to add more."
    if not user and email:
        import uuid
        user = SocUser.objects.create_user(
            username=email.split("@")[0] + "_" + uuid.uuid4().hex[:4],
            email=email, password=None, is_active=False,
        )
    if not user:
        return "error", "User not found. Provide their email to create a pending account."
    if existing:
        return _change_role(tenant, existing.pk, role)
    TenantUser.objects.create(tenant=tenant, user=user, role=role)
    return "success", f"Added {user.username} as {dict(TenantUser.ROLE_CHOICES)[role]}."


def _change_role(tenant, tu_id, new_role):
    if new_role not in dict(TenantUser.ROLE_CHOICES):
        return "error", "Invalid role."
    tu = TenantUser.objects.filter(pk=tu_id, tenant=tenant).select_related("user").first()
    if not tu:
        return "error", "User not found."
    # Never allow the last tenant admin to be demoted (lockout guard).
    if tu.role == "tenant_admin" and new_role != "tenant_admin" and \
            TenantUser.objects.filter(tenant=tenant, role="tenant_admin").count() <= 1:
        return "error", "You cannot remove the last tenant admin. Promote another user first."
    tu.role = new_role
    tu.save()
    return "success", f"Updated {tu.user.username} to {tu.get_role_display()}."


def _remove_user(tenant, tu_id, acting_user):
    tu = TenantUser.objects.filter(pk=tu_id, tenant=tenant).select_related("user").first()
    if not tu:
        return "error", "User not found."
    if tu.user == acting_user:
        return "error", "You cannot remove yourself."
    if tu.role == "tenant_admin" and TenantUser.objects.filter(tenant=tenant, role="tenant_admin").count() <= 1:
        return "error", "You cannot remove the last tenant admin."
    name = tu.user.username
    tu.delete()
    return "success", f"Removed {name}."


def _int(value, default, lo=None, hi=None):
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    if lo is not None:
        v = max(lo, v)
    if hi is not None:
        v = min(hi, v)
    return v


_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,254}$")
_MEM_RE = re.compile(r"^\d{1,5}[kmg]?$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def _tool_from_post(request, tool):
    """Apply the Settings tool form to *tool*. Returns an error string or ''."""
    from soc.models import ScannerTool
    from intergration.vulnerability import tool_engine
    P = request.POST
    tool.name = P.get("name", "").strip()[:80] or tool.key
    tool.category = P.get("category", tool.category)
    if tool.category not in dict(ScannerTool.CATEGORY_CHOICES):
        return "Unknown category."
    tool.icon = P.get("icon", "").strip()[:8] or "🧰"
    tool.tags = P.get("tags", "").strip()[:120]
    tool.description = P.get("description", "").strip()[:300]
    tool.target_hint = P.get("target_hint", "").strip()[:200]
    if tool.runner == "docker":
        tool.image = P.get("image", "").strip()
        if not _IMAGE_RE.match(tool.image):
            return "Docker image must look like 'repo/name:tag' (lowercase)."
        tool.command = P.get("command", "").strip()
        try:
            tool_engine.render_args(tool.command, {k: "x" for k in tool_engine.PLACEHOLDERS})
        except tool_engine.ToolError as exc:
            return str(exc)
        tool.parser = P.get("parser", tool.parser)
        if tool.parser not in dict(ScannerTool.PARSER_CHOICES):
            return "Unknown parser."
        tool.mem_limit = P.get("mem_limit", "1g").strip().lower() or "1g"
        if not _MEM_RE.match(tool.mem_limit):
            return "Memory limit must look like 512m or 2g."
        tool.output_mount = P.get("output_mount", "").strip()
        if tool.output_mount and (not tool.output_mount.startswith("/") or ".." in tool.output_mount
                                  or " " in tool.output_mount):
            return "Output directory must be an absolute container path like /out."
        tool.read_only = P.get("read_only") == "on"
        env = {}
        for line in P.get("env", "").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            k, sep, v = line.partition("=")
            if not sep or not _ENV_KEY_RE.match(k.strip()):
                return f"Bad environment line: {line!r} (use KEY=value)."
            env[k.strip()] = v.strip()
        tool.env = env
    tool.severity = P.get("severity", tool.severity)
    if tool.severity not in dict(ScannerTool.SEVERITY_CHOICES):
        tool.severity = "info"
    tool.timeout = _int(P.get("timeout"), 0, 0, 7200)
    return ""


@login_required
def settings_view(request):
    from soc import tenant_config, permissions
    from soc.models import ScannerTool, ScanSchedule

    m = _tenant_or_403(request)
    tenant = m.tenant
    permissions.require(request, m, "settings")
    is_platform = bool(getattr(request.user, "is_platform_admin", False) or request.user.is_superuser)

    from intergration.models import PlatformIntegration, PlatformIntegrationCredential

    tab = request.GET.get("tab", "integrations")

    def audit(detail, action="settings_change"):
        AuditLog.objects.create(tenant=tenant, user=request.user, action=action, detail=detail[:500],
                                ip_address=request.META.get("REMOTE_ADDR"))

    def back(t):
        return redirect(f"{request.path}?tab={t}")

    # ── POST handlers ───────────────────────────────────────────────────────
    if request.method == "POST":
        action = request.POST.get("action", "")
        P = request.POST

        # Integration save (no action field set — detected by integration_type)
        if not action:
            itype = P.get("integration_type", "").strip()
            if itype not in INTEGRATION_META:
                messages.error(request, "Unknown integration type.")
                return redirect("settings")
            # Integrations are platform-wide (one Wazuh, one OpenCTI… for every
            # tenant), so only platform admins may change them. A tenant admin
            # could otherwise repoint e.g. Wazuh at their own host and capture
            # the stored credentials, or break the service for everyone.
            if not is_platform:
                messages.error(request, "Integrations are managed by your IntelData provider.")
                return back("integrations")

            meta     = INTEGRATION_META[itype]
            base_url = P.get("base_url", "").strip()
            port_raw = P.get("port", "").strip()

            pi = PlatformIntegration.objects.filter(integration_type=itype).first() \
                or PlatformIntegration(integration_type=itype)
            pi.name    = meta["label"]
            pi.enabled = P.get("enabled") == "on"
            if base_url:
                pi.base_url = base_url
            elif not pi.pk:
                pi.base_url = "https://example.com"
            if port_raw:
                pi.port = _int(port_raw, pi.port)
            elif not pi.pk and meta.get("port"):
                pi.port = meta["port"]
            pi.save()

            try:
                cred = pi.credential
            except PlatformIntegrationCredential.DoesNotExist:
                cred = PlatformIntegrationCredential(integration=pi)
            if "username" in meta["fields"]:
                cred.username = P.get("username", "").strip()
            if "password" in meta["fields"] and P.get("password", "").strip():
                cred.password = P["password"].strip()
            if "token" in meta["fields"] and P.get("token", "").strip():
                cred.token = P["token"].strip()
            cred.save()

            if itype == "wazuh" and pi.enabled:
                from django.utils import timezone
                from intergration.wazuh.client import get_platform_wazuh_client
                try:
                    get_platform_wazuh_client(raise_on_error=True)
                    PlatformIntegration.objects.filter(pk=pi.pk).update(
                        status="active", last_error="", updated_at=timezone.now())
                    messages.success(request, "Wazuh connection test passed.")
                except Exception as exc:
                    PlatformIntegration.objects.filter(pk=pi.pk).update(
                        status="error", last_error=str(exc)[:500], updated_at=timezone.now())
                    messages.error(request, "Wazuh connection test failed. Check the integration's last error.")

            if itype == "opencti" and pi.enabled:
                from django.core.cache import cache
                from intergration.threat_intel.opencti_client import get_opencti_client
                cache.delete("opencti:overview")
                try:
                    client = get_opencti_client()
                    version = client.ping() if client else ""
                    if not client:
                        raise RuntimeError("add the URL and API token")
                    PlatformIntegration.objects.filter(pk=pi.pk).update(status="active", last_error="")
                    messages.success(request, f"OpenCTI connection test passed (version {version}).")
                except Exception as exc:
                    PlatformIntegration.objects.filter(pk=pi.pk).update(status="error", last_error=str(exc)[:500])
                    messages.error(request, f"OpenCTI connection test failed: {exc}")

            if itype == "wazuh_indexer" and pi.enabled:
                from django.utils import timezone
                from intergration.wazuh import indexer
                try:
                    n = indexer.test_connection()
                    PlatformIntegration.objects.filter(pk=pi.pk).update(
                        status="active", last_error="", updated_at=timezone.now())
                    messages.success(request, f"Wazuh Indexer connection test passed ({n:,} alerts stored).")
                except Exception as exc:
                    PlatformIntegration.objects.filter(pk=pi.pk).update(
                        status="error", last_error=str(exc)[:500], updated_at=timezone.now())
                    messages.error(request, f"Wazuh Indexer connection test failed: {exc}")

            audit(f"Integration {meta['label']} saved (enabled={pi.enabled})")
            messages.success(request, f"{meta['label']} integration saved.")
            return back("integrations")

        # ── Users (same rules as the Users page) ───────────────────────────
        if action in ("invite_user", "change_role", "remove_user"):
            permissions.require(request, m, "manage_users")
            if action == "invite_user":
                level, msg = _invite_user(tenant, P.get("username", "").strip(),
                                          P.get("email", "").strip(), P.get("role", "readonly"))
            elif action == "change_role":
                level, msg = _change_role(tenant, P.get("tu_id"), P.get("role"))
            else:
                level, msg = _remove_user(tenant, P.get("tu_id"), request.user)
            if level == "success":
                audit(msg)
            getattr(messages, level)(request, msg)
            return back("users")

        # ── Scanner tools ───────────────────────────────────────────────────
        if action in ("save_tool", "delete_tool", "reset_tool", "toggle_tool"):
            # Turning a tool on/off for this tenant is a tenant setting; changing
            # what a tool runs is platform-admin only (see permissions.py).
            permissions.require(request, m, "settings" if action == "toggle_tool" else "manage_tools")
            key = P.get("key", "").strip()
            # Platform admins may edit the platform default; everyone else edits
            # (or creates) a copy that applies to their tenant only.
            scope_platform = is_platform and P.get("scope") == "platform"

            if action == "toggle_tool":
                disabled = set(tenant_config.get(tenant, "scan_config")["disabled_tools"])
                on = P.get("enabled") == "on"
                (disabled.discard if on else disabled.add)(key)
                tenant_config.update(tenant, "scan_config", disabled_tools=sorted(disabled))
                audit(f"Tool {key} {'enabled' if on else 'disabled'}", "tool_change")
                messages.success(request, f"{ScannerTool.display_name(key, tenant.pk)} {'enabled' if on else 'disabled'}.")
                return back("tools")

            if action == "save_tool":
                is_new = P.get("is_new") == "1"
                if is_new:
                    from django.utils.text import slugify
                    key = slugify(key or P.get("name", "")).replace("-", "_")[:40]
                    if not key:
                        messages.error(request, "Give the tool a name or key.")
                        return back("tools")
                    exists = ScannerTool.objects.filter(
                        key=key, tenant=None if scope_platform else tenant).exists() or \
                        (not scope_platform and ScannerTool.objects.filter(key=key, tenant__isnull=True).exists())
                    if exists:
                        messages.error(request, f"A tool with key '{key}' already exists.")
                        return back("tools")
                    tool = ScannerTool(key=key, tenant=None if scope_platform else tenant, builtin=False)
                else:
                    current = ScannerTool.resolve(key, tenant)
                    if current is None:
                        messages.error(request, "Unknown tool.")
                        return back("tools")
                    if scope_platform:
                        tool = ScannerTool.objects.filter(key=key, tenant__isnull=True).first() or current
                    elif current.tenant_id == tenant.pk:
                        tool = current
                    else:  # first edit of a platform tool → tenant copy
                        tool = ScannerTool.objects.get(pk=current.pk)
                        tool.pk = None
                        tool.tenant = tenant
                if scope_platform:
                    tool.enabled = P.get("platform_enabled") == "on"
                err = _tool_from_post(request, tool)
                if err:
                    messages.error(request, err)
                    return redirect(f"{request.path}?tab=tools#tool-{key}")
                tool.updated_by = request.user
                tool.save()
                audit(f"Tool {tool.key} {'created' if is_new else 'updated'} "
                      f"({'platform' if tool.tenant_id is None else 'tenant'}): {tool.image} {tool.command}"[:500],
                      "tool_change")
                messages.success(request, f"{tool.name} saved"
                                 + (" for all tenants." if tool.tenant_id is None else " for this tenant."))
                return redirect(f"{request.path}?tab=tools#tool-{tool.key}")

            if action == "reset_tool":
                from soc.tools import reset_to_default
                own = ScannerTool.objects.filter(key=key, tenant=tenant).first()
                if own and not scope_platform:
                    if own.builtin or ScannerTool.objects.filter(key=key, tenant__isnull=True).exists():
                        own.delete()
                        msg = "Reverted to the platform default."
                    else:
                        msg = "Custom tools have no default to reset to."
                elif scope_platform:
                    g = ScannerTool.objects.filter(key=key, tenant__isnull=True).first()
                    msg = "Restored factory defaults." if g and reset_to_default(g) else "Not a built-in tool."
                else:
                    msg = "Already using the default."
                audit(f"Tool {key} reset: {msg}", "tool_change")
                messages.success(request, msg)
                return back("tools")

            if action == "delete_tool":
                own = ScannerTool.objects.filter(key=key, tenant=tenant, builtin=False).first()
                if not own and scope_platform:
                    own = ScannerTool.objects.filter(key=key, tenant__isnull=True, builtin=False).first()
                if not own:
                    messages.error(request, "Built-in tools can't be deleted — disable or reset them instead.")
                    return back("tools")
                own.delete()
                audit(f"Tool {key} deleted", "tool_change")
                messages.success(request, "Tool deleted.")
                return back("tools")

        # ── Scan management ─────────────────────────────────────────────────
        if action == "save_scan_defaults":
            profile = P.get("scan_profile", "standard")
            tenant_config.update(
                tenant, "scan_config",
                profile=profile if profile in ScanSchedule.PROFILE_SEVERITY else "standard",
                default_target=P.get("default_target", "").strip()[:500],
                threads=_int(P.get("threads"), 10, 1, 200),
                timeout=_int(P.get("timeout"), 600, 30, 7200),
            )
            audit("Scan defaults updated")
            messages.success(request, "Scan defaults saved — used by the scanner, brand and monitoring tools and schedules.")
            return back("scans")

        if action == "save_bp_scan":
            tenant_config.update(tenant, "scan_config",
                                 bp_auto_scan=P.get("bp_auto_scan") == "on",
                                 bp_phishtank_check=P.get("bp_phishtank_check") == "on")
            audit("Brand protection scan settings updated")
            messages.success(request, "Brand protection scan settings saved.")
            return back("scans")

        if action == "save_alert_thresholds":
            th = P.get("incident_threshold", "high")
            tenant_config.update(tenant, "scan_config",
                                 incident_threshold=th if th in ("critical", "high", "medium", "all", "off") else "high",
                                 dedup_window=_int(P.get("dedup_window"), 60, 0, 10080))
            audit("Alert thresholds updated")
            messages.success(request, "Alert thresholds saved.")
            return back("scans")

        if action == "add_schedule":
            target = P.get("sched_target", "").strip()
            tool_key = P.get("sched_tool", "nuclei")
            tool = ScannerTool.resolve(tool_key, tenant)
            freq = P.get("sched_freq", "weekly")
            profile = P.get("sched_profile", "standard")
            if not target or tool is None:
                messages.error(request, "Pick a tool and enter a target.")
                return back("scans")
            if tool.runner == "docker":
                from intergration.vulnerability import tool_engine
                try:
                    tool_engine.validate_target(target)
                except tool_engine.ToolError as exc:
                    messages.error(request, str(exc))
                    return back("scans")
            ScanSchedule.objects.create(
                tenant=tenant, target=target[:500], tool=tool.key,
                frequency=freq if freq in dict(ScanSchedule.FREQ_CHOICES) else "weekly",
                profile=profile if profile in dict(ScanSchedule.PROFILE_CHOICES) else "standard",
                next_run=timezone.now(),
            )
            audit(f"Scheduled {tool.name} {freq} against {target}")
            messages.success(request, f"{tool.name} scheduled {freq} against {target}. "
                                      "It runs on the next scheduler pass.")
            return back("scans")

        if action == "toggle_schedule":
            sched = ScanSchedule.objects.filter(pk=P.get("schedule_id"), tenant=tenant).first()
            if sched:
                sched.active = not sched.active
                sched.save(update_fields=["active"])
                messages.success(request, f"Schedule {'resumed' if sched.active else 'paused'}.")
            return back("scans")

        if action == "delete_schedule":
            ScanSchedule.objects.filter(pk=P.get("schedule_id"), tenant=tenant).delete()
            audit("Scan schedule removed")
            messages.success(request, "Schedule removed.")
            return back("scans")

        # ── System ──────────────────────────────────────────────────────────
        if action == "save_retention":
            from soc.retention import apply_retention
            tenant_config.update(
                tenant, "sys_config",
                alert_retention_days=_int(P.get("alert_retention_days"), 90, 7, 3650),
                audit_retention_days=_int(P.get("audit_retention_days"), 365, 30, 3650),
                scan_retention_days=_int(P.get("scan_retention_days"), 180, 7, 3650),
            )
            removed = apply_retention(tenant)
            audit(f"Retention updated; purged {removed}")
            messages.success(request, "Retention saved and applied now — "
                             f"removed {removed['alerts']} alerts, {removed['scans']} scans, "
                             f"{removed['audit']} audit entries older than the limits.")
            return back("system")

        if action in ("purge_alerts", "purge_scans"):
            if not is_platform and m.role != "tenant_admin":
                messages.error(request, "Only tenant admins can purge data.")
                return back("system")
            if action == "purge_alerts":
                from soc.models import SIEMAlert
                count = SIEMAlert.objects.filter(tenant=tenant).delete()[0]
                msg = f"Purged {count} alert records."
            else:
                count = VulnScan.objects.filter(tenant=tenant).delete()[0]
                ContainerScan.objects.filter(tenant=tenant).delete()
                msg = f"Cleared {count} scan records."
            audit(msg)
            messages.success(request, msg)
            return back("system")

        # ── Preferences ─────────────────────────────────────────────────────
        if action == "save_notifications":
            values = {
                "alert_email": P.get("alert_email", "").strip(),
                "webhook_url": P.get("webhook_url", "").strip(),
                "notify_severities": [s_ for s_ in ["critical", "high", "medium", "low", "info"]
                                      if P.get(f"notify_{s_}")],
                "notify_alerts":  bool(P.get("notify_alerts")),
                "notify_kev":     bool(P.get("notify_kev")),
                "notify_monitor": bool(P.get("notify_monitor")),
            }
            for secret in ("slack_webhook", "pagerduty_key"):
                val = P.get(secret, "").strip()
                if val:
                    values[secret] = val
                if P.get(f"clear_{secret}"):
                    values[secret] = ""
            tenant_config.update(tenant, "prefs_config", **values)
            audit("Notification preferences updated")
            messages.success(request, "Notification preferences saved.")
            return back("prefs")

        if action == "test_notification":
            from soc import notify
            test = Incident(tenant=tenant, pk=0, title="Test notification from IntelData SOC",
                            description="If you can read this, notifications are working.",
                            severity=(tenant_config.get(tenant, "prefs_config")["notify_severities"] or ["high"])[0],
                            category="other")
            notify.notify_incident(test, background=False)
            messages.success(request, "Test notification sent to every configured channel.")
            return back("prefs")

        if action == "save_display":
            tenant_config.update(
                tenant, "prefs_config",
                dashboard_refresh=_int(P.get("dashboard_refresh"), 60, 0, 3600),
                alerts_per_page=_int(P.get("alerts_per_page"), 25, 10, 500),
                sound_alerts=P.get("sound_alerts") == "on",
                compact_sidebar=P.get("compact_sidebar") == "on",
            )
            audit("Display preferences updated")
            messages.success(request, "Display preferences saved.")
            return back("prefs")

        if action == "save_reports":
            tenant_config.update(
                tenant, "prefs_config",
                weekly_report=P.get("weekly_report") == "on",
                monthly_report=P.get("monthly_report") == "on",
                vuln_digest=P.get("vuln_digest") == "on",
                report_emails=P.get("report_emails", "").strip(),
            )
            audit("Report settings updated")
            messages.success(request, "Report settings saved.")
            return back("prefs")

        if action == "regenerate_api_token":
            import secrets
            tenant_config.update(tenant, "prefs_config", api_token=secrets.token_hex(24))
            audit("API token regenerated")
            messages.success(request, "API token regenerated.")
            return back("prefs")

        messages.error(request, "Unknown action.")
        return redirect("settings")

    # ── GET: build context ──────────────────────────────────────────────────
    from soc.tools import availability
    from intergration.vulnerability.tool_engine import PLACEHOLDERS

    integrations_by_group = {}
    active_count = 0
    pis = {pi.integration_type: pi for pi in PlatformIntegration.objects.all()}
    for itype, meta in INTEGRATION_META.items():
        pi = pis.get(itype)
        cred = None
        if pi:
            try:
                cred = pi.credential
            except PlatformIntegrationCredential.DoesNotExist:
                cred = None
            if pi.enabled:
                active_count += 1
        integrations_by_group.setdefault(meta["group"], []).append({
            "type": itype, "meta": meta, "pi": pi, "cred": cred,
            "status": pi.status if pi else "unconfigured",
            "enabled": pi.enabled if pi else False,
        })

    team = TenantUser.objects.filter(tenant=tenant).select_related("user").order_by("role", "user__username")
    scan_config = tenant_config.get(tenant, "scan_config")
    tools = ScannerTool.for_tenant(tenant)
    disabled = set(scan_config.get("disabled_tools") or [])
    avail = availability(tools)
    tool_rows = [{
        "t": t,
        "on": t.key not in disabled,
        "env_text": "\n".join(f"{k}={v}" for k, v in (t.env or {}).items()),
        "scope": "tenant" if t.tenant_id else "platform",
        "overridden": bool(t.tenant_id and (t.builtin or ScannerTool.objects.filter(key=t.key, tenant__isnull=True).exists())),
        "avail": avail.get(t.key, {}),
    } for t in tools]
    enabled_count = sum(1 for r in tool_rows if r["on"] and r["t"].enabled)

    prefs = tenant_config.get(tenant, "prefs_config")
    try:
        from subscriptions.utils import within_user_limit as _wul
        _, seats_used, seats_limit = _wul(tenant)
    except Exception:
        seats_used, seats_limit = team.count(), 0

    return render(request, "soc/settings.html", {
        "membership":             m,
        "integrations_by_group":  integrations_by_group,
        "field_labels":           FIELD_LABELS,
        "active_integrations_count": active_count,
        "team":                   team,
        "roles":                  TenantUser.ROLE_CHOICES,
        "seats_used":             seats_used,
        "seats_limit":            seats_limit,
        "perm_columns":           permissions.PERMISSIONS,
        "perm_table":             permissions.permission_table(),
        "can_manage_users":       permissions.can(request, m, "manage_users"),
        "can_manage_tools":       permissions.can(request, m, "manage_tools"),
        "can_toggle_tools":       permissions.can(request, m, "settings"),
        **(_job_status() if is_platform else {}),
        "is_platform":            is_platform,
        "scan_config":            scan_config,
        "profiles":               ScanSchedule.PROFILE_CHOICES,
        "profile_severity":       ScanSchedule.PROFILE_SEVERITY,
        "frequencies":            ScanSchedule.FREQ_CHOICES,
        "scheduled_scans":        ScanSchedule.objects.filter(tenant=tenant).order_by("target"),
        "tool_rows":              tool_rows,
        "tool_names":             {t.key: t.name for t in tools},
        "enabled_tool_count":     enabled_count,
        "categories":             ScannerTool.CATEGORY_CHOICES,
        "parsers":                ScannerTool.PARSER_CHOICES,
        "tool_severities":        ScannerTool.SEVERITY_CHOICES,
        "placeholders":           PLACEHOLDERS,
        "default_timeout":        getattr(settings_mod, "SCANNER_TIMEOUT", 600),
        "sys_config":             tenant_config.get(tenant, "sys_config"),
        "prefs":                  prefs,
        "severities":             Incident.SEVERITY_CHOICES,
        "recent_audit":           AuditLog.objects.filter(tenant=tenant).select_related("user")[:8],
        "api_token":              prefs.get("api_token", ""),
        "tab":                    tab,
    })
