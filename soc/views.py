from django.db import models as dj_models
from django.shortcuts import render, get_object_or_404, redirect
from django.http import HttpResponse, JsonResponse
from django.contrib.auth.decorators import login_required
from django.utils import timezone
from django.contrib import messages
import csv
import json

from accounts.models import TenantUser
from soc.models import Incident, IncidentComment, BrandDomain, MonitorCheck, PatchStatus, BackupJob


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _get_membership(request):
    return (
        TenantUser.objects.filter(user=request.user)
        .select_related("tenant")
        .exclude(tenant__schema_name="public")
        .first()
    )


def _tenant_or_403(request):
    m = _get_membership(request)
    if not m:
        from django.core.exceptions import PermissionDenied
        raise PermissionDenied
    return m


# ─────────────────────────────────────────────────────────────────────────────
# Dashboard (existing, enhanced with real counts)
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def dashboard(request):
    memberships = TenantUser.objects.filter(user=request.user).select_related("tenant")
    m = memberships.first()

    ctx = {"memberships": memberships}

    if m:
        tenant = m.tenant
        # Live counts
        ctx["open_incidents"]    = Incident.objects.filter(status__in=["open", "investigating"]).count()
        ctx["monitor_down"]      = MonitorCheck.objects.filter(tenant=tenant, status="down").count()
        ctx["monitor_total"]     = MonitorCheck.objects.filter(tenant=tenant).count()
        ctx["backup_failed"]     = BackupJob.objects.filter(tenant=tenant, status="failed").count()
        ctx["brand_domains"]     = BrandDomain.objects.filter(tenant=tenant, status__in=["new", "confirmed"]).count()
        ctx["patch_missing"]     = PatchStatus.objects.filter(tenant=tenant, status="missing").count()

        # Wazuh alerts
        try:
            from intergration.wazuh.alerts import get_alerts
            ctx["recent_alerts"] = get_alerts(tenant, limit=5)
        except Exception:
            ctx["recent_alerts"] = []

    return render(request, "soc/dashboard.html", ctx)


# ─────────────────────────────────────────────────────────────────────────────
# Alerts
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def alerts_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    try:
        from intergration.wazuh.alerts import get_alerts
        alerts = get_alerts(tenant, limit=50)
    except Exception:
        alerts = []

    return render(request, "soc/alerts.html", {
        "alerts":     alerts,
        "membership": m,
    })


@login_required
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

@login_required
def incidents_list(request):
    m = _tenant_or_403(request)

    qs = Incident.objects.all()
    status_filter = request.GET.get("status", "")
    if status_filter:
        qs = qs.filter(status=status_filter)

    return render(request, "soc/incidents.html", {
        "incidents":  qs,
        "membership": m,
        "statuses":   Incident.STATUS_CHOICES,
        "active_filter": status_filter,
    })


@login_required
def incident_detail(request, pk):
    m = _tenant_or_403(request)
    incident = get_object_or_404(Incident, pk=pk)

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "comment":
            body = request.POST.get("body", "").strip()
            if body:
                IncidentComment.objects.create(
                    incident=incident, author=request.user, body=body
                )
        elif action == "update_status":
            new_status = request.POST.get("status")
            if new_status in dict(Incident.STATUS_CHOICES):
                if new_status == "resolved" and not incident.resolved_at:
                    incident.resolved_at = timezone.now()
                incident.status = new_status
                incident.save()
        elif action == "assign":
            user_id = request.POST.get("user_id")
            from accounts.models import User
            try:
                incident.assigned_to = User.objects.get(pk=user_id)
                incident.save()
            except User.DoesNotExist:
                pass
        return redirect("incident_detail", pk=pk)

    team = TenantUser.objects.filter(tenant=m.tenant).select_related("user")
    return render(request, "soc/incident_detail.html", {
        "incident":  incident,
        "comments":  incident.comments.all(),
        "membership": m,
        "team":      team,
        "statuses":  Incident.STATUS_CHOICES,
    })


@login_required
def incident_create(request):
    m = _tenant_or_403(request)

    if request.method == "POST":
        inc = Incident.objects.create(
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

    domains = BrandDomain.objects.filter(tenant=tenant)
    stats = {
        "critical": domains.filter(risk="critical").count(),
        "high":     domains.filter(risk="high").count(),
        "medium":   domains.filter(risk="medium").count(),
        "low":      domains.filter(risk="low").count(),
        "takedown_requested": domains.filter(status="takedown_requested").count(),
    }

    return render(request, "soc/brand_protection.html", {
        "domains":    domains,
        "stats":      stats,
        "membership": m,
        "statuses":   BrandDomain.STATUS_CHOICES,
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
        if action == "add_check":
            MonitorCheck.objects.create(
                tenant     = tenant,
                name       = request.POST.get("name", "").strip(),
                target     = request.POST.get("target", "").strip(),
                check_type = request.POST.get("check_type", "http"),
            )
            messages.success(request, "Monitor added.")
        elif action == "delete_check":
            MonitorCheck.objects.filter(pk=request.POST.get("check_id"), tenant=tenant).delete()
            messages.success(request, "Monitor removed.")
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
        return redirect("monitoring")

    checks = MonitorCheck.objects.filter(tenant=tenant)
    up_count   = checks.filter(status="up").count()
    down_count = checks.filter(status="down").count()

    return render(request, "soc/monitoring.html", {
        "checks":     checks,
        "up_count":   up_count,
        "down_count": down_count,
        "membership": m,
        "check_types": MonitorCheck._meta.get_field("check_type").choices,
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
            agents = get_agents(tenant)
            client = get_platform_wazuh_client()
            for agent in agents:
                agent_id = agent.get("id")
                vuln_data = client.get(f"/vulnerability/{agent_id}", params={"limit": 1, "offset": 0})
                total_vulns = vuln_data.get("data", {}).get("total_affected_items", 0)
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
    stats = {
        "patched":  patches.filter(status="patched").count(),
        "missing":  patches.filter(status="missing").count(),
        "pending":  patches.filter(status="pending").count(),
        "unknown":  patches.filter(status="unknown").count(),
    }
    return render(request, "soc/patch_management.html", {
        "patches":    patches,
        "stats":      stats,
        "membership": m,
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

@login_required
def threat_intel_view(request):
    m = _tenant_or_403(request)

    results = None
    query   = ""
    query_type = "ip"
    error   = None

    if request.method == "POST":
        query      = request.POST.get("query", "").strip()
        query_type = request.POST.get("query_type", "ip")
        results    = {}

        # AbuseIPDB
        if query_type == "ip":
            try:
                from intergration.threat_intel.abuseipdb_client import get_abuseipdb_client
                client = get_abuseipdb_client()
                if client:
                    results["abuseipdb"] = client.check_ip(query)
            except Exception as e:
                results["abuseipdb_error"] = str(e)

        # OTX
        try:
            from intergration.threat_intel.otx_client import get_otx_client
            client = get_otx_client()
            if client:
                if query_type == "ip":
                    results["otx"] = client.lookup_ip(query)
                elif query_type == "domain":
                    results["otx"] = client.lookup_domain(query)
                elif query_type == "hash":
                    results["otx"] = client.lookup_hash(query)
                elif query_type == "url":
                    results["otx"] = client.lookup_url(query)
        except Exception as e:
            results["otx_error"] = str(e)

        # MISP
        try:
            from intergration.threat_intel.misp_client import get_misp_client
            client = get_misp_client()
            if query_type == "ip":
                results["misp"] = client.search_by_ip(query)
            elif query_type == "domain":
                results["misp"] = client.search_by_domain(query)
            elif query_type == "hash":
                results["misp"] = client.search_by_hash(query)
        except Exception as e:
            results["misp_error"] = str(e)

    # Recent MISP events for the feed tab
    try:
        from intergration.threat_intel.misp_client import get_misp_client
        misp = get_misp_client()
        recent_events = misp.get_recent_events(limit=5).get("response", [])
    except Exception:
        recent_events = []

    return render(request, "soc/threat_intel.html", {
        "membership":    m,
        "query":         query,
        "query_type":    query_type,
        "results":       results,
        "recent_events": recent_events,
        "query_types":   [("ip", "IP Address"), ("domain", "Domain"), ("hash", "File Hash"), ("url", "URL")],
    })


# ─────────────────────────────────────────────────────────────────────────────
# Reporting
# ─────────────────────────────────────────────────────────────────────────────

@login_required
def reports_view(request):
    m = _tenant_or_403(request)
    tenant = m.tenant

    from django.utils import timezone
    from datetime import timedelta
    from django.db.models import Count

    thirty_days_ago = timezone.now() - timedelta(days=30)
    incidents_qs = Incident.objects.all()

    # Severity breakdown
    by_sev = {row["severity"]: row["cnt"] for row in
              incidents_qs.values("severity").annotate(cnt=Count("pk"))}
    # Category breakdown
    by_cat = {row["category"]: row["cnt"] for row in
              incidents_qs.values("category").annotate(cnt=Count("pk"))}

    stats = {
        "open_incidents": incidents_qs.filter(status="open").count(),
        "investigating":  incidents_qs.filter(status="investigating").count(),
        "resolved_30d":   incidents_qs.filter(status="resolved", resolved_at__gte=thirty_days_ago).count(),
        "total_incidents": incidents_qs.count(),
        "by_severity": by_sev,
        "by_category": by_cat,
    }

    return render(request, "soc/reports.html", {
        "membership": m,
        "incidents":  incidents_qs.order_by("-created_at")[:15],
        "patches":    PatchStatus.objects.filter(tenant=tenant)[:20],
        "domains":    BrandDomain.objects.filter(tenant=tenant)[:10],
        "stats":      stats,
    })


@login_required
def export_incidents_csv(request):
    m = _tenant_or_403(request)
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="incidents.csv"'
    writer = csv.writer(response)
    writer.writerow(["ID", "Title", "Severity", "Status", "Category", "Source IP",
                     "Affected Host", "MITRE Tactic", "MITRE Technique",
                     "Assigned To", "Detected At", "Resolved At", "Created At"])
    for inc in Incident.objects.all():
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
